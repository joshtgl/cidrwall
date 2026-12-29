use crate::{
    config::{Config, ListName, Tc as TcConfig, TcAttachOrder},
    counters::CounterMaps,
    ebpf_lists::{self, Capacity, ListMaps, resolve_interfaces},
    metrics::ApplyStats,
    tcx::{self, TcxLinks},
};
use anyhow::{Context, Result};
use aya::{Ebpf, EbpfLoader, programs::SchedClassifier};
use cidrwall_common::Policy;
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::TryInto,
    fs,
    path::{Path, PathBuf},
};

const LABEL: &str = "TC";
const LINKS: &str = "links";
const PROGRAM: &str = "cidrwall_tc";
const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cidrwall-tc"));

pub struct TcManager {
    config: TcConfig,
    /// The lists each interface drops.
    dropped: BTreeMap<String, BTreeSet<ListName>>,
    interfaces: BTreeMap<u32, String>,
    _ebpf: Ebpf,
    lists: ListMaps,
    counters: CounterMaps,
    links: TcxLinks,
}

impl TcManager {
    pub fn new(config: &Config, dropped: BTreeMap<String, BTreeSet<ListName>>) -> Result<Self> {
        let tc = config.tc.clone();
        fs::create_dir_all(&tc.pin_path)
            .with_context(|| format!("create TC pin directory {}", tc.pin_path.display()))?;
        fs::create_dir_all(link_dir(&tc))
            .with_context(|| format!("create TC link directory {}", link_dir(&tc).display()))?;

        let interfaces = resolve_interfaces(LABEL, dropped.keys())?;
        let capacity = Capacity {
            ipv4: tc.ipv4_max_entries,
            ipv6: tc.ipv6_max_entries,
        };
        let mut loader = EbpfLoader::new();
        loader.default_map_pin_directory(&tc.pin_path);
        ListMaps::configure(&mut loader, capacity);
        let mut ebpf = loader.load(OBJECT).context("load cidrwall TC object")?;

        let lists = ListMaps::take(&mut ebpf, LABEL, config.tc_lists(), capacity, &tc.pin_path)?;
        let counters = CounterMaps::take(&mut ebpf, LABEL)?;

        let program: &mut SchedClassifier = ebpf
            .program_mut(PROGRAM)
            .context("TC object has no cidrwall_tc program")?
            .try_into()?;
        program.load().context("load cidrwall TCX program")?;

        let links = TcxLinks::new(
            PROGRAM,
            link_dir(&tc),
            tc.attach_order == TcAttachOrder::First,
        );
        Ok(Self {
            config: tc,
            dropped,
            interfaces,
            _ebpf: ebpf,
            lists,
            counters,
            links,
        })
    }

    pub fn activate(&mut self) -> Result<()> {
        self.counters
            .sync(&self.interfaces.keys().copied().collect());
        self.links.replace(&mut self._ebpf, &self.interfaces)
    }

    pub fn reload(&mut self, config: &Config, reason: &str) -> Result<ApplyStats> {
        let policies = self.policies()?;
        self.lists.reload(config, &policies, reason)
    }

    fn policies(&self) -> Result<BTreeMap<u32, Policy>> {
        let mut policies = BTreeMap::new();
        for (ifindex, name) in &self.interfaces {
            let mut policy = Policy::default();
            for list in self.dropped.get(name).into_iter().flatten() {
                policy.all |= self.lists.bit(list)?;
            }
            policies.insert(*ifindex, policy);
        }
        Ok(policies)
    }

    pub fn interfaces(&self) -> &BTreeMap<u32, String> {
        &self.interfaces
    }

    pub fn reconcile(&mut self) -> Result<()> {
        self.interfaces = resolve_interfaces(LABEL, self.dropped.keys())?;
        let policies = self.policies()?;
        self.lists.sync_policies(&policies)?;
        self.counters
            .sync(&self.interfaces.keys().copied().collect());
        self.links.repair(&mut self._ebpf, &self.interfaces)
    }

    pub fn cleanup(mut self) -> Result<()> {
        let pin_path = self.config.pin_path.clone();
        self.links.detach()?;
        drop(self);
        remove_map_pins(&pin_path)
    }

    pub fn cleanup_pinned(config: &TcConfig) -> Result<()> {
        ebpf_lists::validate_pinned(LABEL, &config.pin_path)?;
        tcx::unpin_all(&link_dir(config))?;
        remove_map_pins(&config.pin_path)
    }
}

fn remove_map_pins(pin_path: &Path) -> Result<()> {
    ebpf_lists::remove_pins(LABEL, pin_path, &[], &[LINKS])
}

fn link_dir(config: &TcConfig) -> PathBuf {
    config.pin_path.join(LINKS)
}
