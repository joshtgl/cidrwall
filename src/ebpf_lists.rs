//! The list maps shared by the XDP and TCX backends.
//!
//! Every list a backend uses is merged into one longest-prefix trie per address family. An entry
//! holds a bit for each list that contains the prefix, and `POLICY` says what each interface does
//! with those bits, so a packet needs one lookup however many lists there are. Tries and policies
//! exist twice; a reload fills the inactive slot and then switches to it.

use crate::{
    blocklist::{self, AddressPrefix, Intervals, Source},
    config::{Config, ListName, open_list},
    counters::{self, COUNTERS, COUNTERS_UNKNOWN},
    metrics::ApplyStats,
};
use anyhow::{Context, Result, bail};
use aya::{
    Ebpf, EbpfLoader,
    maps::{
        Array, HashMap, Map, MapData, PerCpuArray,
        lpm_trie::{Key, LpmTrie},
    },
};
use cidrwall_common::{Control, Counters, LAYOUT_VERSION, Policy, PolicyKey, SLOT_COUNT};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::TryInto,
    fs,
    path::Path,
};

const CONTROL: &str = "CONTROL";
const IPV4: [&str; 2] = ["IPV4_A", "IPV4_B"];
const IPV6: [&str; 2] = ["IPV6_A", "IPV6_B"];
const POLICY: &str = "POLICY";

/// `ARPHRD_ETHER` and `ARPHRD_LOOPBACK`, the device types whose packets start with an Ethernet
/// header.
const ETHERNET_TYPES: [u32; 2] = [1, 772];

type Trie<K> = LpmTrie<MapData, K, u8>;

/// Map capacities, per address family.
#[derive(Debug, Clone, Copy)]
pub struct Capacity {
    pub ipv4: u32,
    pub ipv6: u32,
}

pub struct ListMaps {
    label: &'static str,
    /// Sorted, so a list's position gives its bit.
    lists: Vec<ListName>,
    capacity: Capacity,
    control: Array<MapData, Control>,
    ipv4: Slots<[u8; 4]>,
    ipv6: Slots<[u8; 16]>,
    policy: HashMap<MapData, PolicyKey, Policy>,
    drops: PerCpuArray<MapData, Counters>,
    loaded: bool,
}

struct Slots<K> {
    a: Trie<K>,
    b: Trie<K>,
}

impl ListMaps {
    /// Set the capacities before the object that contains the maps is loaded.
    pub fn configure(loader: &mut EbpfLoader<'_>, capacity: Capacity) {
        for name in IPV4 {
            loader.map_max_entries(name, capacity.ipv4);
        }
        for name in IPV6 {
            loader.map_max_entries(name, capacity.ipv6);
        }
    }

    pub fn take(
        ebpf: &mut Ebpf,
        label: &'static str,
        lists: BTreeSet<ListName>,
        capacity: Capacity,
        pin_path: &Path,
    ) -> Result<Self> {
        let mut control: Array<_, Control> = take(ebpf, label, CONTROL)?.try_into()?;
        let current = control.get(&0, 0)?;
        if current.layout_version == 0 {
            activate(&mut control, 0)?;
        } else {
            check_layout(current).with_context(|| {
                format!("{} contains incompatible {label} maps", pin_path.display())
            })?;
        }
        let [ipv4_a, ipv4_b] = IPV4;
        let [ipv6_a, ipv6_b] = IPV6;
        Ok(Self {
            label,
            lists: lists.into_iter().collect(),
            capacity,
            control,
            ipv4: Slots {
                a: take(ebpf, label, ipv4_a)?.try_into()?,
                b: take(ebpf, label, ipv4_b)?.try_into()?,
            },
            ipv6: Slots {
                a: take(ebpf, label, ipv6_a)?.try_into()?,
                b: take(ebpf, label, ipv6_b)?.try_into()?,
            },
            policy: take(ebpf, label, POLICY)?.try_into()?,
            drops: take(ebpf, label, counters::LIST_DROPS)?.try_into()?,
            loaded: false,
        })
    }

    /// The bit that marks `list` in the maps.
    pub fn bit(&self, list: &ListName) -> Result<u8> {
        self.lists
            .iter()
            .position(|known| known == list)
            .and_then(|position| 1u8.checked_shl(position as u32))
            .with_context(|| format!("list {list} has no place in the {} maps", self.label))
    }

    /// Load every list and the interfaces' policies into the inactive slot, then switch to it.
    pub fn reload(
        &mut self,
        config: &Config,
        policies: &BTreeMap<u32, Policy>,
        reason: &str,
    ) -> Result<ApplyStats> {
        let label = self.label;
        let active = self.control.get(&0, 0)?.active_slot;
        let inactive = 1 - active;
        self.clear(inactive)?;
        let filled = self
            .fill(config, inactive)
            .and_then(|stats| self.write_policies(inactive, policies).map(|()| stats));
        let stats = match filled {
            Ok(stats) => stats,
            Err(error) => {
                if let Err(clear) = self.clear(inactive) {
                    log::error!("failed to clear rejected {label} staging slot: {clear:#}");
                }
                return Err(error).with_context(|| format!("stage {label} lists"));
            }
        };
        activate(&mut self.control, inactive)?;
        if !self.loaded {
            // Until now the counts could belong to other lists, from an earlier configuration.
            self.reset_drops()?;
            self.loaded = true;
        }
        if let Err(error) = self.clear(active) {
            log::error!("obsolete {label} slot cleanup deferred: {error:#}");
        }
        let names: Vec<_> = self.lists.iter().map(ListName::as_str).collect();
        log::info!(
            "activated {label} lists: reason={reason} lists={} ipv4_prefixes={} ipv6_prefixes={} slot={inactive}",
            names.join(","),
            stats.ipv4_prefixes,
            stats.ipv6_prefixes,
        );
        Ok(stats)
    }

    fn fill(&mut self, config: &Config, slot: u32) -> Result<ApplyStats> {
        let label = self.label;
        let Capacity { ipv4, ipv6 } = self.capacity;
        let mut sources = Vec::new();
        for list in &self.lists {
            sources.push(Source {
                name: list.to_string(),
                mask: self.bit(list)?,
                intervals: Intervals::new(open_list(config.list_path(list)?)?),
            });
        }
        let mut stats = ApplyStats {
            slot,
            ..ApplyStats::default()
        };
        let (v4, v6) = (self.ipv4.get(slot), self.ipv6.get(slot));
        blocklist::merge(&mut sources, |interval, mask| {
            for prefix in blocklist::interval_prefixes(interval) {
                match prefix {
                    AddressPrefix::V4 {
                        address,
                        prefix_len,
                    } => {
                        if stats.ipv4_prefixes >= u64::from(ipv4) {
                            bail!("{label} IPv4 map capacity exceeded ({ipv4})");
                        }
                        let key = Key::new(u32::from(prefix_len), address.octets());
                        v4.insert(&key, &mask, 0)?;
                        stats.ipv4_prefixes += 1;
                    }
                    AddressPrefix::V6 {
                        address,
                        prefix_len,
                    } => {
                        if stats.ipv6_prefixes >= u64::from(ipv6) {
                            bail!("{label} IPv6 map capacity exceeded ({ipv6})");
                        }
                        let key = Key::new(u32::from(prefix_len), address.octets());
                        v6.insert(&key, &mask, 0)?;
                        stats.ipv6_prefixes += 1;
                    }
                }
            }
            Ok(())
        })?;
        stats.source_cidrs = self
            .lists
            .iter()
            .cloned()
            .zip(sources.iter().map(|source| source.intervals.cidrs()))
            .collect();
        Ok(stats)
    }

    /// Bring the active slot's policies in line with interfaces that came or went.
    pub fn sync_policies(&mut self, policies: &BTreeMap<u32, Policy>) -> Result<()> {
        let state = self.control.get(&0, 0)?;
        check_layout(state).with_context(|| format!("{} control map", self.label))?;
        self.write_policies(state.active_slot, policies)
    }

    /// Make `slot` hold exactly these policies.
    fn write_policies(&mut self, slot: u32, policies: &BTreeMap<u32, Policy>) -> Result<()> {
        for (ifindex, policy) in policies {
            let key = PolicyKey {
                ifindex: *ifindex,
                slot,
            };
            self.policy
                .insert(&key, policy, 0)
                .with_context(|| format!("set {} policy for ifindex {ifindex}", self.label))?;
        }
        let stale: Vec<_> = self
            .policy
            .keys()
            .filter(|key| {
                !matches!(key, Ok(key) if key.slot != slot || policies.contains_key(&key.ifindex))
            })
            .collect::<Result<_, _>>()?;
        for key in stale {
            self.policy.remove(&key).with_context(|| {
                format!("remove {} policy for ifindex {}", self.label, key.ifindex)
            })?;
        }
        Ok(())
    }

    fn reset_drops(&mut self) -> Result<()> {
        for index in 0..self.drops.len() {
            self.drops.set(index, counters::zeroed()?, 0)?;
        }
        Ok(())
    }

    fn clear(&mut self, slot: u32) -> Result<()> {
        clear(self.ipv4.get(slot))?;
        clear(self.ipv6.get(slot))
    }
}

impl<K> Slots<K> {
    fn get(&mut self, slot: u32) -> &mut Trie<K> {
        if slot == 0 { &mut self.a } else { &mut self.b }
    }
}

fn clear<K: aya::Pod>(trie: &mut Trie<K>) -> Result<()> {
    let keys: Vec<_> = trie.keys().collect::<Result<_, _>>()?;
    for key in keys {
        trie.remove(&key)?;
    }
    Ok(())
}

fn take(ebpf: &mut Ebpf, label: &str, name: &str) -> Result<Map> {
    ebpf.take_map(name)
        .with_context(|| format!("{label} object has no {name} map"))
}

fn activate(control: &mut Array<MapData, Control>, slot: u32) -> Result<()> {
    let state = Control {
        layout_version: LAYOUT_VERSION,
        active_slot: slot,
    };
    Ok(control.set(0, &state, 0)?)
}

fn check_layout(state: Control) -> Result<()> {
    if state.layout_version != LAYOUT_VERSION || state.active_slot >= SLOT_COUNT {
        bail!(
            "unsupported map layout (version={}, active_slot={})",
            state.layout_version,
            state.active_slot
        );
    }
    Ok(())
}

/// Refuse to clean up state that this version did not write.
pub fn validate_pinned(label: &str, pin_path: &Path) -> Result<()> {
    let path = pin_path.join(CONTROL);
    if !path.exists() {
        bail!("no cidrwall {label} state exists at {}", pin_path.display());
    }
    let control = Array::<_, Control>::try_from(Map::Array(MapData::from_pin(&path)?))?;
    check_layout(control.get(&0, 0)?)
        .with_context(|| format!("refusing to clean {label} state at {}", pin_path.display()))
}

/// Remove the shared maps' pins, the backend's `extra` ones, its empty link directories and
/// finally the pin directory.
pub fn remove_pins(
    label: &str,
    pin_path: &Path,
    extra: &[&str],
    link_directories: &[&str],
) -> Result<()> {
    let maps = [
        CONTROL,
        POLICY,
        COUNTERS,
        COUNTERS_UNKNOWN,
        counters::LIST_DROPS,
    ];
    for name in maps.iter().chain(&IPV4).chain(&IPV6).chain(extra).copied() {
        let path = pin_path.join(name);
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("remove {label} map pin {}", path.display()))?;
        }
    }
    for directory in link_directories
        .iter()
        .map(|name| pin_path.join(name))
        .chain([pin_path.to_path_buf()])
    {
        if directory.exists() {
            fs::remove_dir(&directory)
                .with_context(|| format!("remove {label} directory {}", directory.display()))?;
        }
    }
    Ok(())
}

fn read_number(path: &Path) -> Result<u32> {
    fs::read_to_string(path)
        .with_context(|| format!("read {}", path.display()))?
        .trim()
        .parse()
        .with_context(|| format!("parse {}", path.display()))
}

/// Interface indexes by name. Every interface must carry Ethernet frames. An interface that was recreated has a new one.
pub fn resolve_interfaces<'a>(
    label: &str,
    names: impl IntoIterator<Item = &'a String>,
) -> Result<BTreeMap<u32, String>> {
    let mut interfaces = BTreeMap::new();
    for name in names {
        if name.contains('/') || name == "." || name == ".." {
            bail!("invalid interface name {name:?}");
        }
        let device = Path::new("/sys/class/net").join(name);
        let ifindex = read_number(&device.join("ifindex"))
            .with_context(|| format!("{label} interface {name:?} does not exist"))?;
        // The programs would find no IP header there and let every packet pass.
        let kind = read_number(&device.join("type"))?;
        if !ETHERNET_TYPES.contains(&kind) {
            bail!(
                "{label} rules cannot filter {name}: its packets have no Ethernet header (device type {kind}), as on WireGuard, PPP and TUN interfaces; use nftables rules for it"
            );
        }
        if interfaces.insert(ifindex, name.clone()).is_some() {
            bail!("multiple {label} interfaces resolved to ifindex {ifindex}");
        }
    }
    Ok(interfaces)
}
