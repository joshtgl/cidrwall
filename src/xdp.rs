use crate::{
    config::{Config, ListName, Xdp as XdpConfig, XdpFilter, XdpMode as ConfigMode},
    counters::CounterMaps,
    ebpf_lists::{self, Capacity, ListMaps, resolve_interfaces},
    metrics::ApplyStats,
    tcx::{self, TcxLinks},
};
use anyhow::{Context, Result, anyhow};
use aya::{
    Ebpf, EbpfLoader,
    maps::{HashMap, Map, MapData, PerCpuArray},
    programs::{
        SchedClassifier, Xdp, XdpMode,
        links::{FdLink, PinnedLink},
        xdp::XdpLink,
    },
};
use cidrwall_common::{FlowEvent, FlowState, FlowTimeouts, Policy, packet::FlowKey};
use nix::time::{ClockId, clock_gettime};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::TryInto,
    fs,
    path::{Path, PathBuf},
};

const LABEL: &str = "XDP";
const FLOWS: &str = "FLOWS";
const FLOW_EVENTS: &str = "FLOW_EVENTS";
const PROGRAM: &str = "cidrwall";
const TRACKER: &str = "cidrwall_track";
const FLOW_TIMEOUT_NS: &str = "FLOW_TIMEOUT_NS";
const FLOW_UNREPLIED_TIMEOUT_NS: &str = "FLOW_UNREPLIED_TIMEOUT_NS";
const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cidrwall-xdp"));

const LINKS: &str = "links";
const TRACKER_LINKS: &str = "track-links";

/// The filter for each interface and list.
type Filters = BTreeMap<(String, ListName), XdpFilter>;

pub struct XdpManager {
    config: XdpConfig,
    filters: Filters,
    interfaces: BTreeMap<u32, String>,
    policies: BTreeMap<u32, Policy>,
    _ebpf: Ebpf,
    lists: ListMaps,
    counters: CounterMaps,
    links: BTreeMap<u32, PinnedLink>,
    trackers: TcxLinks,
}

impl XdpManager {
    pub fn new(config: &Config, filters: Filters) -> Result<Self> {
        let xdp = config.xdp.clone();
        fs::create_dir_all(&xdp.pin_path)
            .with_context(|| format!("create XDP pin directory {}", xdp.pin_path.display()))?;
        fs::create_dir_all(link_dir(&xdp))
            .with_context(|| format!("create XDP link directory {}", link_dir(&xdp).display()))?;

        let interfaces = resolve_interfaces(LABEL, names(&filters))?;
        let capacity = Capacity {
            ipv4: xdp.ipv4_max_entries,
            ipv6: xdp.ipv6_max_entries,
        };
        let timeouts = flow_timeouts(&xdp);
        let mut loader = EbpfLoader::new();
        loader
            .default_map_pin_directory(&xdp.pin_path)
            .map_max_entries(FLOWS, xdp.flow_max_entries)
            .override_global(FLOW_TIMEOUT_NS, &timeouts.replied, true)
            .override_global(FLOW_UNREPLIED_TIMEOUT_NS, &timeouts.unreplied, true);
        ListMaps::configure(&mut loader, capacity);
        let mut ebpf = loader.load(OBJECT).context("load cidrwall XDP object")?;

        let lists = ListMaps::take(
            &mut ebpf,
            LABEL,
            config.xdp_lists(),
            capacity,
            &xdp.pin_path,
        )?;
        let counters = CounterMaps::take(&mut ebpf, LABEL)?;
        let links = open_owned_links(&xdp, interfaces.keys().copied().collect())?;

        let program: &mut Xdp = ebpf
            .program_mut(PROGRAM)
            .context("XDP object has no cidrwall program")?
            .try_into()?;
        program.load().context("load cidrwall XDP program")?;
        if config.tracks_flows() {
            let tracker: &mut SchedClassifier = ebpf
                .program_mut(TRACKER)
                .context("XDP object has no cidrwall_track program")?
                .try_into()?;
            tracker
                .load()
                .context("load cidrwall flow tracking program")?;
        }
        // First, so an earlier program that redirects or ends processing cannot hide a flow.
        let trackers = TcxLinks::new(TRACKER, tracker_dir(&xdp), true);

        let mut manager = Self {
            config: xdp,
            filters,
            interfaces,
            policies: BTreeMap::new(),
            _ebpf: ebpf,
            lists,
            counters,
            links,
            trackers,
        };
        // Flows must be recorded before any interface starts relying on them.
        manager.start_tracking()?;
        // Lists and policies stay as an earlier run left them until the first load. An interface
        // that run did not have drops everything they contain in the meantime.
        manager.policies = manager.policies()?;
        manager.replace_link_programs()?;
        manager.reconcile_links()?;
        Ok(manager)
    }

    pub fn reload(&mut self, config: &Config, reason: &str) -> Result<ApplyStats> {
        self.lists.reload(config, &self.policies, reason)
    }

    pub fn interfaces(&self) -> &BTreeMap<u32, String> {
        &self.interfaces
    }

    pub fn reconcile(&mut self) -> Result<()> {
        self.interfaces = resolve_interfaces(LABEL, names(&self.filters))?;
        let obsolete: Vec<_> = self
            .links
            .keys()
            .filter(|ifindex| !self.interfaces.contains_key(ifindex))
            .copied()
            .collect();
        for ifindex in obsolete {
            if let Some(link) = self.links.remove(&ifindex) {
                drop(link.unpin().context("unpin obsolete XDP link")?);
            }
        }
        let tracked = self.tracked_interfaces();
        self.trackers.repair(&mut self._ebpf, &tracked)?;
        self.policies = self.policies()?;
        self.lists.sync_policies(&self.policies)?;
        self.reconcile_links()
    }

    /// Tracked flows that have not expired. Walks the whole table, so it is not for every scrape.
    pub fn live_flows(&self) -> Result<u64> {
        let map = MapData::from_pin(self.config.pin_path.join(FLOWS))?;
        let flows = HashMap::<_, FlowKey, u64>::try_from(Map::LruHashMap(map))?;
        let timeouts = flow_timeouts(&self.config);
        let now = clock_gettime(ClockId::CLOCK_MONOTONIC).context("read the monotonic clock")?;
        let now = u64::try_from(std::time::Duration::from(now).as_nanos())?;
        let mut live = 0;
        // The walk starts over when the flow it stands on is evicted. The limit ends it.
        for flow in flows.iter().take(self.config.flow_max_entries as usize) {
            let (_, raw) = flow?;
            live += u64::from(timeouts.is_live(FlowState::from_raw(raw), now));
        }
        Ok(live)
    }

    fn tracked_interfaces(&self) -> BTreeMap<u32, String> {
        self.interfaces
            .iter()
            .filter(|(_, name)| {
                self.filters.iter().any(|((interface, _), filter)| {
                    interface == *name && *filter == XdpFilter::NewTracked
                })
            })
            .map(|(ifindex, name)| (*ifindex, name.clone()))
            .collect()
    }

    fn start_tracking(&mut self) -> Result<()> {
        let tracked = self.tracked_interfaces();
        if !tracked.is_empty() {
            let dir = tracker_dir(&self.config);
            fs::create_dir_all(&dir).with_context(|| {
                format!("create flow tracking link directory {}", dir.display())
            })?;
        }
        self.trackers.replace(&mut self._ebpf, &tracked)
    }

    fn policies(&self) -> Result<BTreeMap<u32, Policy>> {
        let mut policies = BTreeMap::new();
        for (ifindex, name) in &self.interfaces {
            let policy: &mut Policy = policies.entry(*ifindex).or_default();
            for ((interface, list), filter) in &self.filters {
                if interface != name {
                    continue;
                }
                let lists = match filter {
                    XdpFilter::All => &mut policy.all,
                    XdpFilter::NewTracked => &mut policy.track,
                    XdpFilter::NewWithNftables => &mut policy.nftables,
                };
                *lists |= self.lists.bit(list)?;
            }
        }
        Ok(policies)
    }

    pub fn cleanup(mut self) -> Result<()> {
        let pin_path = self.config.pin_path.clone();
        for (_, link) in std::mem::take(&mut self.links) {
            drop(link.unpin().context("unpin XDP link")?);
        }
        self.trackers.detach()?;
        drop(self);
        remove_map_pins(&pin_path)
    }

    pub fn cleanup_pinned(config: &XdpConfig) -> Result<()> {
        ebpf_lists::validate_pinned(LABEL, &config.pin_path)?;
        if link_dir(config).exists() {
            for entry in fs::read_dir(link_dir(config))? {
                let path = entry?.path();
                if path.is_file() {
                    drop(PinnedLink::from_pin(&path)?.unpin()?);
                }
            }
        }
        tcx::unpin_all(&tracker_dir(config))?;
        remove_map_pins(&config.pin_path)
    }

    fn reconcile_links(&mut self) -> Result<()> {
        self.counters
            .sync(&self.interfaces.keys().copied().collect());
        let missing: Vec<_> = self
            .interfaces
            .iter()
            .filter(|(ifindex, _)| !self.links.contains_key(ifindex))
            .map(|(ifindex, name)| (*ifindex, name.clone()))
            .collect();
        let mut attached = Vec::new();
        for (ifindex, name) in missing {
            let result = self.attach(&name, ifindex);
            if let Err(error) = result {
                for ifindex in attached {
                    if let Some(link) = self.links.remove(&ifindex)
                        && let Err(cleanup) = link.unpin()
                    {
                        log::error!("failed to roll back XDP link {ifindex}: {cleanup}");
                    }
                }
                return Err(error)
                    .with_context(|| format!("attach XDP to {name} (ifindex {ifindex})"));
            }
            attached.push(ifindex);
        }
        Ok(())
    }

    /// Point every existing link at the program loaded by this process. XDP allows one program
    /// per interface, so the kernel swaps it in place on the link; the interface is never left
    /// unfiltered. The attach mode is part of the link and is kept.
    fn replace_link_programs(&mut self) -> Result<()> {
        let program: &mut Xdp = self
            ._ebpf
            .program_mut(PROGRAM)
            .context("XDP object has no cidrwall program")?
            .try_into()?;
        let new_program = program.info()?.id();
        for (ifindex, pinned) in std::mem::take(&mut self.links) {
            let name = self.interfaces.get(&ifindex).map_or("?", String::as_str);
            let link = FdLink::from(pinned);
            let old_program = link.info()?.program_id();
            let link = XdpLink::try_from(link)
                .with_context(|| format!("owned link for ifindex {ifindex} is not an XDP link"))?;
            let id = program
                .attach_to_link(link)
                .with_context(|| format!("replace XDP program on {name} (ifindex {ifindex})"))?;
            drop(program.take_link(id)?);
            let path = link_path(&self.config, ifindex);
            let pinned = PinnedLink::from_pin(&path)
                .with_context(|| format!("reopen XDP link {}", path.display()))?;
            self.links.insert(ifindex, pinned);
            log::info!(
                "replaced XDP program: interface={name} ifindex={ifindex} program={old_program}->{new_program}"
            );
        }
        Ok(())
    }

    fn attach(&mut self, name: &str, ifindex: u32) -> Result<()> {
        let modes: &[XdpMode] = match self.config.mode {
            ConfigMode::Auto => &[XdpMode::Driver, XdpMode::Skb],
            ConfigMode::Native => &[XdpMode::Driver],
            ConfigMode::Generic => &[XdpMode::Skb],
        };
        let mut last = None;
        for (position, mode) in modes.iter().copied().enumerate() {
            let program: &mut Xdp = self
                ._ebpf
                .program_mut(PROGRAM)
                .context("XDP object has no cidrwall program")?
                .try_into()?;
            match program.attach(ifindex, mode) {
                Ok(id) => {
                    let link = program.take_link(id)?;
                    let fd_link: FdLink = link.try_into().map_err(|_| {
                        anyhow!(
                            "kernel used legacy XDP attachment, which cannot be pinned persistently"
                        )
                    })?;
                    let pinned = fd_link.pin(link_path(&self.config, ifindex))?;
                    self.links.insert(ifindex, pinned);
                    log::info!("attached XDP: interface={name} ifindex={ifindex} mode={mode:?}");
                    return Ok(());
                }
                Err(error) if position + 1 < modes.len() && unsupported_native(&error) => {
                    log::warn!("native XDP unsupported on {name}; retrying generic mode: {error}");
                    last = Some(error);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(last.context("no XDP attachment mode succeeded")?.into())
    }
}

/// An unanswered flow never outlives an answered one.
fn flow_timeouts(config: &XdpConfig) -> FlowTimeouts {
    let nanoseconds = |seconds: u64| seconds.saturating_mul(1_000_000_000);
    let replied = nanoseconds(config.flow_timeout_secs);
    FlowTimeouts {
        replied,
        unreplied: nanoseconds(config.flow_unreplied_timeout_secs).min(replied),
    }
}

/// The interfaces XDP rules cover.
fn names(filters: &Filters) -> BTreeSet<&String> {
    filters.keys().map(|(interface, _)| interface).collect()
}

fn open_owned_links(
    config: &XdpConfig,
    desired: BTreeSet<u32>,
) -> Result<BTreeMap<u32, PinnedLink>> {
    let mut links = BTreeMap::new();
    for entry in fs::read_dir(link_dir(config))? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Ok(ifindex) = name.parse::<u32>() else {
            continue;
        };
        let link = PinnedLink::from_pin(&path)
            .with_context(|| format!("open owned XDP link {}", path.display()))?;
        if desired.contains(&ifindex) {
            links.insert(ifindex, link);
        } else {
            drop(
                link.unpin()
                    .with_context(|| format!("remove obsolete XDP link {}", path.display()))?,
            );
        }
    }
    Ok(links)
}

fn unsupported_native(error: &aya::programs::ProgramError) -> bool {
    let mut source: &(dyn std::error::Error + 'static) = error;
    loop {
        if let Some(io) = source.downcast_ref::<std::io::Error>() {
            return matches!(io.raw_os_error(), Some(22 | 45 | 95));
        }
        let Some(next) = source.source() else {
            return false;
        };
        source = next;
    }
}

fn remove_map_pins(pin_path: &Path) -> Result<()> {
    let maps = [FLOWS, FLOW_EVENTS];
    ebpf_lists::remove_pins(LABEL, pin_path, &maps, &[LINKS, TRACKER_LINKS])
}

fn link_dir(config: &XdpConfig) -> PathBuf {
    config.pin_path.join(LINKS)
}

fn tracker_dir(config: &XdpConfig) -> PathBuf {
    config.pin_path.join(TRACKER_LINKS)
}

/// Flow-tracking totals summed across CPUs.
pub fn read_flow_events(pin_path: &Path) -> Result<Vec<(FlowEvent, u64)>> {
    let map = MapData::from_pin(pin_path.join(FLOW_EVENTS))?;
    let events = PerCpuArray::<_, u64>::try_from(Map::PerCpuArray(map))?;
    FlowEvent::ALL
        .into_iter()
        .map(|event| Ok((event, events.get(&(event as u32), 0)?.iter().sum())))
        .collect()
}

fn link_path(config: &XdpConfig, ifindex: u32) -> PathBuf {
    link_dir(config).join(ifindex.to_string())
}
