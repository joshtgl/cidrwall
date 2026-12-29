use crate::{
    blocklist::{AddressInterval, StreamStats},
    config::{Config, ListName},
    rules::RenderedRule,
};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[cfg(feature = "native-netlink")]
#[allow(unsafe_code)]
mod ffi;

#[cfg(feature = "native-netlink")]
const LAYOUT_MARKER: &str = "__cidrwall_layout_v3";
/// Marks tables from before named lists, which are converted in place.
#[cfg(feature = "native-netlink")]
const PREVIOUS_LAYOUT_MARKER: &str = "__cidrwall_layout_v2";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListGeneration {
    pub list: ListName,
    pub ipv4_set: String,
    pub ipv6_set: String,
    pub ipv4_intervals: u64,
    pub ipv6_intervals: u64,
    pub ipv4_boundaries: u64,
    pub ipv6_boundaries: u64,
    pub source_cidrs: u64,
}

/// The set generation each list's rules use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActiveGenerations(BTreeMap<ListName, ListGeneration>);

impl ActiveGenerations {
    pub fn get(&self, list: &ListName) -> Option<&ListGeneration> {
        self.0.get(list)
    }

    pub fn set(&mut self, generation: ListGeneration) {
        self.0.insert(generation.list.clone(), generation);
    }

    pub fn iter(&self) -> impl Iterator<Item = &ListGeneration> {
        self.0.values()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutStatus {
    Absent,
    Current,
    /// Written by a version without named lists. Its rules stay until the new ones replace them.
    Previous,
    Incompatible,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    Healthy,
    /// Lists whose sets are missing or have the wrong number of elements.
    Damaged(BTreeSet<ListName>),
    LayoutDamaged,
}

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("netlink transaction failed: {0}")]
    Netlink(#[from] std::io::Error),
    #[error("native netlink support was disabled at build time")]
    Disabled,
    #[error("flowtable offload uses protected interface(s): {0:?}")]
    FlowtableBypass(BTreeSet<String>),
    #[error("hardware-offloaded flowtable uses TC-protected interface(s): {0:?}")]
    HardwareFlowtableBypass(BTreeSet<String>),
    #[error("hardware-offloaded flowtable hides outgoing flows on tracked XDP interface(s): {0:?}")]
    TrackedHardwareFlowtable(BTreeSet<String>),
    #[error("invalid kernel object name: {0}")]
    InvalidName(String),
    #[error("refusing to remove an incompatible cidrwall layout")]
    IncompatibleLayout,
}

pub trait Backend {
    fn cleanup(&mut self, config: &Config) -> Result<(), BackendError>;
    fn layout_status(&mut self, config: &Config) -> Result<LayoutStatus, BackendError>;
    fn bootstrap(&mut self, config: &Config, rules: &[RenderedRule]) -> Result<(), BackendError>;
    fn begin_stage(
        &mut self,
        config: &Config,
        list: &ListName,
    ) -> Result<ListGeneration, BackendError>;
    fn populate(
        &mut self,
        config: &Config,
        stage: &ListGeneration,
        intervals: &[AddressInterval],
    ) -> Result<(), BackendError>;
    fn activate_initial(
        &mut self,
        config: &Config,
        rules: &[RenderedRule],
        active: &ActiveGenerations,
    ) -> Result<(), BackendError>;
    fn activate_list(
        &mut self,
        config: &Config,
        rules: &[RenderedRule],
        generation: &ListGeneration,
    ) -> Result<(), BackendError>;
    fn discard(&mut self, config: &Config, stage: &ListGeneration) -> Result<(), BackendError>;
    /// Remove everything cidrwall created that `rules` and `active` no longer use.
    fn cleanup_obsolete(
        &mut self,
        config: &Config,
        rules: &[RenderedRule],
        active: &ActiveGenerations,
    ) -> Result<(), BackendError>;
    fn health(
        &mut self,
        config: &Config,
        active: &ActiveGenerations,
    ) -> Result<Health, BackendError>;
    fn repair_rules(
        &mut self,
        config: &Config,
        rules: &[RenderedRule],
        active: &ActiveGenerations,
    ) -> Result<(), BackendError>;
    fn flowtable_conflicts(
        &mut self,
        protected: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, BackendError>;
    fn hardware_flowtable_conflicts(
        &mut self,
        protected: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, BackendError>;
}

pub fn apply_stats(stage: &mut ListGeneration, stats: StreamStats) {
    stage.ipv4_intervals = stats.ipv4_intervals;
    stage.ipv6_intervals = stats.ipv6_intervals;
    stage.ipv4_boundaries = stats.ipv4_boundaries;
    stage.ipv6_boundaries = stats.ipv6_boundaries;
    stage.source_cidrs = stats.cidrs;
}

/// Packets and bytes nftables dropped for one list, read from its named counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropCounter {
    pub list: ListName,
    pub family: &'static str,
    pub packets: u64,
    pub bytes: u64,
}

#[cfg(feature = "native-netlink")]
pub use native::{NftnlBackend, drop_counters};

#[cfg(not(feature = "native-netlink"))]
pub fn drop_counters(_: &Config) -> Result<Vec<DropCounter>, BackendError> {
    Err(BackendError::Disabled)
}

#[cfg(not(feature = "native-netlink"))]
#[derive(Default)]
pub struct NftnlBackend;

#[cfg(not(feature = "native-netlink"))]
impl NftnlBackend {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(not(feature = "native-netlink"))]
impl Backend for NftnlBackend {
    fn cleanup(&mut self, _: &Config) -> Result<(), BackendError> {
        Err(BackendError::Disabled)
    }
    fn layout_status(&mut self, _: &Config) -> Result<LayoutStatus, BackendError> {
        Err(BackendError::Disabled)
    }
    fn bootstrap(&mut self, _: &Config, _: &[RenderedRule]) -> Result<(), BackendError> {
        Err(BackendError::Disabled)
    }
    fn begin_stage(&mut self, _: &Config, _: &ListName) -> Result<ListGeneration, BackendError> {
        Err(BackendError::Disabled)
    }
    fn populate(
        &mut self,
        _: &Config,
        _: &ListGeneration,
        _: &[AddressInterval],
    ) -> Result<(), BackendError> {
        Err(BackendError::Disabled)
    }
    fn activate_initial(
        &mut self,
        _: &Config,
        _: &[RenderedRule],
        _: &ActiveGenerations,
    ) -> Result<(), BackendError> {
        Err(BackendError::Disabled)
    }
    fn activate_list(
        &mut self,
        _: &Config,
        _: &[RenderedRule],
        _: &ListGeneration,
    ) -> Result<(), BackendError> {
        Err(BackendError::Disabled)
    }
    fn discard(&mut self, _: &Config, _: &ListGeneration) -> Result<(), BackendError> {
        Err(BackendError::Disabled)
    }
    fn cleanup_obsolete(
        &mut self,
        _: &Config,
        _: &[RenderedRule],
        _: &ActiveGenerations,
    ) -> Result<(), BackendError> {
        Err(BackendError::Disabled)
    }
    fn health(&mut self, _: &Config, _: &ActiveGenerations) -> Result<Health, BackendError> {
        Err(BackendError::Disabled)
    }
    fn repair_rules(
        &mut self,
        _: &Config,
        _: &[RenderedRule],
        _: &ActiveGenerations,
    ) -> Result<(), BackendError> {
        Err(BackendError::Disabled)
    }
    fn flowtable_conflicts(
        &mut self,
        _: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, BackendError> {
        Err(BackendError::Disabled)
    }
    fn hardware_flowtable_conflicts(
        &mut self,
        _: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, BackendError> {
        Err(BackendError::Disabled)
    }
}

#[cfg(feature = "native-netlink")]
mod native {
    use super::ffi::{
        AlignedNetlinkBuffer, ChainInfo, CounterInfo, CounterObject, ExistingElements,
        ExistingSetMessage, Flowtable, IntervalSet, NamedCounter, NamedLookup, NetlinkRequest,
        RuleFlush, SetInfo, TableInfo,
    };
    use super::*;
    use crate::config::Connections;
    use crate::rules::AddressField;
    use crate::zones::Chain as RuleChain;
    use nftnl::{
        Batch, Chain, FinalizedBatch, Hook, MsgType, ProtoFamily, Rule, Table, nft_expr,
        nftnl_sys::libc, set::SetKey,
    };
    use std::{
        ffi::{CStr, CString},
        io,
        net::{Ipv4Addr, Ipv6Addr},
    };

    const FAMILIES: [(&str, u8); 2] = [
        ("ipv4", libc::NFPROTO_IPV4 as u8),
        ("ipv6", libc::NFPROTO_IPV6 as u8),
    ];
    const ADDRESSES: [AddressField; 2] = [AddressField::Source, AddressField::Destination];
    /// Dispatch chains of the layout before named lists.
    const PREVIOUS_CHAINS: [&str; 2] = ["inbound_dispatch", "outbound_dispatch"];

    /// The chain that looks one address up in one list's sets. Its rules are the only ones that
    /// name those sets, so a reload replaces just this chain.
    fn dispatch_name(list: &ListName, address: AddressField) -> String {
        format!("{list}_{}", address.name())
    }

    fn drop_counter_name(list: &ListName, address: AddressField, family: &str) -> String {
        format!("{}_{family}_drops", dispatch_name(list, address))
    }

    /// Every list and address combination the rules look up.
    fn dispatches(rules: &[RenderedRule]) -> BTreeSet<(&ListName, AddressField)> {
        rules
            .iter()
            .map(|rule| (&rule.list, rule.address))
            .collect()
    }

    pub fn drop_counters(config: &Config) -> Result<Vec<DropCounter>, BackendError> {
        let objects = counter_inventory(&config.nftables.table)?;
        let mut counters = Vec::new();
        for list in config.nftables_lists() {
            for (family, _) in FAMILIES {
                let names = ADDRESSES.map(|address| drop_counter_name(&list, address, family));
                let mut found = objects
                    .iter()
                    .filter(|object| names.contains(&object.name))
                    .peekable();
                if found.peek().is_none() {
                    continue;
                }
                let (packets, bytes) = found.fold((0u64, 0u64), |(packets, bytes), object| {
                    (
                        packets.saturating_add(object.packets),
                        bytes.saturating_add(object.bytes),
                    )
                });
                counters.push(DropCounter {
                    list: list.clone(),
                    family,
                    packets,
                    bytes,
                });
            }
        }
        Ok(counters)
    }

    pub struct NftnlBackend {
        next_generation: u64,
        warned_missing_counts: bool,
    }
    impl NftnlBackend {
        pub fn new() -> Self {
            Self {
                next_generation: 1,
                warned_missing_counts: false,
            }
        }
    }
    impl Default for NftnlBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Backend for NftnlBackend {
        fn cleanup(&mut self, config: &Config) -> Result<(), BackendError> {
            match self.layout_status(config)? {
                LayoutStatus::Absent => return Ok(()),
                LayoutStatus::Incompatible => return Err(BackendError::IncompatibleLayout),
                LayoutStatus::Current | LayoutStatus::Previous => {}
            }
            let table_name = cstring(&config.nftables.table)?;
            let table = Table::new(&table_name, ProtoFamily::Inet);
            let mut batch = Batch::with_page_size(config.nftables.batch_page_bytes);
            batch.add(&table, MsgType::Del);
            send_and_process(&batch.finalize()).map_err(Into::into)
        }
        fn layout_status(&mut self, config: &Config) -> Result<LayoutStatus, BackendError> {
            let tables = table_names()?;
            if !tables.contains(&config.nftables.table) {
                return Ok(LayoutStatus::Absent);
            }
            let sets = set_inventory(&config.nftables.table)?;
            self.observe_generations(sets.keys());
            Ok(if sets.contains_key(LAYOUT_MARKER) {
                LayoutStatus::Current
            } else if sets.contains_key(PREVIOUS_LAYOUT_MARKER) {
                LayoutStatus::Previous
            } else {
                LayoutStatus::Incompatible
            })
        }

        fn bootstrap(
            &mut self,
            config: &Config,
            rules: &[RenderedRule],
        ) -> Result<(), BackendError> {
            let table_name = cstring(&config.nftables.table)?;
            let table = Table::new(&table_name, ProtoFamily::Inet);
            let base = BaseChains::new(config, &table);
            let dispatch = dispatch_chains(rules, &table)?;
            let marker_name = cstring(LAYOUT_MARKER)?;
            let marker = interval_set::<Ipv4Addr>(&marker_name, 90, &table);
            let mut batch = Batch::with_page_size(config.nftables.batch_page_bytes);
            batch.add(&table, MsgType::Add);
            for chain in base.iter().chain(dispatch.values()) {
                batch.add(chain, MsgType::Add);
            }
            batch.add(marker.as_set(), MsgType::Add);
            add_base_rules(&mut batch, &base, rules)?;
            send_and_process(&batch.finalize()).map_err(Into::into)
        }

        fn begin_stage(
            &mut self,
            config: &Config,
            list: &ListName,
        ) -> Result<ListGeneration, BackendError> {
            let generation = self.next_generation;
            self.next_generation = self
                .next_generation
                .checked_add(1)
                .ok_or_else(|| BackendError::InvalidName("generation counter exhausted".into()))?;
            let ipv4_set = format!("{list}_v4_g{generation:016x}");
            let ipv6_set = format!("{list}_v6_g{generation:016x}");
            let table_name = cstring(&config.nftables.table)?;
            let table = Table::new(&table_name, ProtoFamily::Inet);
            let v4_name = cstring(&ipv4_set)?;
            let v6_name = cstring(&ipv6_set)?;
            let v4 = interval_set::<Ipv4Addr>(&v4_name, 1, &table);
            let v6 = interval_set::<Ipv6Addr>(&v6_name, 2, &table);
            let mut batch = Batch::with_page_size(config.nftables.batch_page_bytes);
            batch.add(v4.as_set(), MsgType::Add);
            batch.add(v6.as_set(), MsgType::Add);
            send_and_process(&batch.finalize())?;
            Ok(ListGeneration {
                list: list.clone(),
                ipv4_set,
                ipv6_set,
                ipv4_intervals: 0,
                ipv6_intervals: 0,
                ipv4_boundaries: 0,
                ipv6_boundaries: 0,
                source_cidrs: 0,
            })
        }

        fn populate(
            &mut self,
            config: &Config,
            stage: &ListGeneration,
            intervals: &[AddressInterval],
        ) -> Result<(), BackendError> {
            let Some(first) = intervals.first() else {
                return Ok(());
            };
            let table_name = cstring(&config.nftables.table)?;
            let table = Table::new(&table_name, ProtoFamily::Inet);
            let mut batch = Batch::with_page_size(config.nftables.batch_page_bytes);
            match first {
                AddressInterval::V4 { .. } => {
                    let name = cstring(&stage.ipv4_set)?;
                    let mut set = IntervalSet::<Ipv4Addr>::existing(&name, &table);
                    for interval in intervals {
                        let AddressInterval::V4 { first, after_last } = interval else {
                            return Err(BackendError::InvalidName(
                                "mixed-family population chunk".into(),
                            ));
                        };
                        set.add_range(first, after_last.as_ref())?;
                    }
                    batch.add_iter(
                        set.as_set().elems_iter().map(ExistingElements::new),
                        MsgType::Add,
                    );
                }
                AddressInterval::V6 { .. } => {
                    let name = cstring(&stage.ipv6_set)?;
                    let mut set = IntervalSet::<Ipv6Addr>::existing(&name, &table);
                    for interval in intervals {
                        let AddressInterval::V6 { first, after_last } = interval else {
                            return Err(BackendError::InvalidName(
                                "mixed-family population chunk".into(),
                            ));
                        };
                        set.add_range(first, after_last.as_ref())?;
                    }
                    batch.add_iter(
                        set.as_set().elems_iter().map(ExistingElements::new),
                        MsgType::Add,
                    );
                }
            }
            send_and_process(&batch.finalize()).map_err(Into::into)
        }

        fn activate_initial(
            &mut self,
            config: &Config,
            rules: &[RenderedRule],
            active: &ActiveGenerations,
        ) -> Result<(), BackendError> {
            replace_rules(config, rules, active)
        }

        fn activate_list(
            &mut self,
            config: &Config,
            rules: &[RenderedRule],
            generation: &ListGeneration,
        ) -> Result<(), BackendError> {
            replace_dispatch(config, rules, generation)
        }

        fn discard(&mut self, config: &Config, stage: &ListGeneration) -> Result<(), BackendError> {
            remove_objects(
                config,
                &[],
                &[],
                &[stage.ipv4_set.clone(), stage.ipv6_set.clone()],
            )
        }

        fn cleanup_obsolete(
            &mut self,
            config: &Config,
            rules: &[RenderedRule],
            active: &ActiveGenerations,
        ) -> Result<(), BackendError> {
            let table = &config.nftables.table;
            let mut keep = BTreeSet::new();
            for (list, address) in dispatches(rules) {
                keep.insert(dispatch_name(list, address));
                keep.extend(FAMILIES.map(|(name, _)| drop_counter_name(list, address, name)));
            }
            for generation in active.iter() {
                keep.extend([generation.ipv4_set.clone(), generation.ipv6_set.clone()]);
            }
            let obsolete =
                |name: &String, owned: fn(&str) -> bool| owned(name) && !keep.contains(name);
            remove_objects(
                config,
                &chain_inventory(table)?
                    .into_iter()
                    .filter(|name| obsolete(name, is_dispatch))
                    .collect::<Vec<_>>(),
                &counter_inventory(table)?
                    .into_iter()
                    .map(|counter| counter.name)
                    .filter(|name| obsolete(name, is_drop_counter))
                    .collect::<Vec<_>>(),
                &set_inventory(table)?
                    .into_keys()
                    .filter(|name| {
                        obsolete(name, |name| {
                            generation_family(name).is_some() || name == PREVIOUS_LAYOUT_MARKER
                        })
                    })
                    .collect::<Vec<_>>(),
            )
        }

        fn health(
            &mut self,
            config: &Config,
            active: &ActiveGenerations,
        ) -> Result<Health, BackendError> {
            let sets = set_inventory(&config.nftables.table)?;
            if !sets.contains_key(LAYOUT_MARKER) {
                log::warn!(
                    "nftables layout verification failed: table=inet {} marker_set={} expected=present actual=absent",
                    config.nftables.table,
                    LAYOUT_MARKER
                );
                return Ok(Health::LayoutDamaged);
            }
            let report_unavailable = !self.warned_missing_counts;
            let inspect = |name: &str, expected: u64| match sets.get(name) {
                None => {
                    log::warn!("nftables set missing: set={name} expected_elements={expected}");
                    (true, false)
                }
                Some(Some(actual)) if u64::from(*actual) != expected => {
                    log::warn!(
                        "nftables set element count mismatch: set={name} expected_elements={expected} actual_elements={actual}"
                    );
                    (true, false)
                }
                Some(Some(_)) => (false, false),
                Some(None) => {
                    if report_unavailable {
                        log::warn!(
                            "nftables set element count unavailable: set={name} expected_elements={expected} actual_elements=unavailable"
                        );
                    }
                    (false, true)
                }
            };
            let mut damaged = BTreeSet::new();
            let mut unavailable = false;
            for value in active.iter() {
                for (name, expected) in [
                    (&value.ipv4_set, value.ipv4_intervals),
                    (&value.ipv6_set, value.ipv6_intervals),
                ] {
                    let (bad, unknown) = inspect(name, expected);
                    if bad {
                        damaged.insert(value.list.clone());
                    }
                    unavailable |= unknown;
                }
            }
            if unavailable && !self.warned_missing_counts {
                log::warn!(
                    "kernel does not report nftables set element counts; reconciliation will verify set presence but cannot detect element-count mismatches"
                );
                self.warned_missing_counts = true;
            }
            Ok(if damaged.is_empty() {
                Health::Healthy
            } else {
                Health::Damaged(damaged)
            })
        }

        fn repair_rules(
            &mut self,
            config: &Config,
            rules: &[RenderedRule],
            active: &ActiveGenerations,
        ) -> Result<(), BackendError> {
            replace_rules(config, rules, active)
        }

        fn flowtable_conflicts(
            &mut self,
            protected: &BTreeSet<String>,
        ) -> Result<BTreeSet<String>, BackendError> {
            flowtable_conflicts(protected, false).map_err(Into::into)
        }

        fn hardware_flowtable_conflicts(
            &mut self,
            protected: &BTreeSet<String>,
        ) -> Result<BTreeSet<String>, BackendError> {
            flowtable_conflicts(protected, true).map_err(Into::into)
        }
    }

    impl NftnlBackend {
        fn observe_generations<'a>(&mut self, names: impl Iterator<Item = &'a String>) {
            for name in names {
                if let Some(hex) = name.rsplit_once("_g").map(|(_, value)| value)
                    && let Ok(value) = u64::from_str_radix(hex, 16)
                {
                    self.next_generation = self.next_generation.max(value.saturating_add(1));
                }
            }
        }
    }

    fn cstring(value: &str) -> Result<CString, BackendError> {
        CString::new(value).map_err(|_| BackendError::InvalidName(value.into()))
    }

    fn interval_set<'a, T: SetKey>(name: &CStr, id: u32, table: &'a Table) -> IntervalSet<'a, T> {
        IntervalSet::new(name, id, table)
    }

    struct BaseChains<'a> {
        input: Chain<'a>,
        forward: Chain<'a>,
        output: Chain<'a>,
    }

    impl<'a> BaseChains<'a> {
        fn new(config: &Config, table: &'a Table) -> Self {
            let hooked = |name, hook| {
                let mut chain = Chain::new(name, table);
                chain.set_hook(hook, config.nftables.priority);
                chain
            };
            Self {
                input: hooked(c"input", Hook::In),
                forward: hooked(c"forward", Hook::Forward),
                output: hooked(c"output", Hook::Out),
            }
        }

        fn iter(&self) -> impl Iterator<Item = &Chain<'a>> {
            [&self.input, &self.forward, &self.output].into_iter()
        }

        fn get(&self, chain: RuleChain) -> &Chain<'a> {
            match chain {
                RuleChain::Input => &self.input,
                RuleChain::Forward => &self.forward,
                RuleChain::Output => &self.output,
            }
        }
    }

    fn dispatch_chains<'rules, 'table>(
        rules: &'rules [RenderedRule],
        table: &'table Table,
    ) -> Result<BTreeMap<(&'rules ListName, AddressField), Chain<'table>>, BackendError> {
        dispatches(rules)
            .into_iter()
            .map(|(list, address)| {
                let name = cstring(&dispatch_name(list, address))?;
                Ok(((list, address), Chain::new(&name, table)))
            })
            .collect()
    }

    fn add_base_rules(
        batch: &mut Batch,
        base: &BaseChains<'_>,
        rules: &[RenderedRule],
    ) -> Result<(), BackendError> {
        use nftnl::expr::{InterfaceName, Verdict};
        // Rules that drop everything come first: the neighbour discovery a `new` rule accepts
        // must still be dropped when it comes from another list.
        let (all, new): (Vec<_>, Vec<_>) = rules
            .iter()
            .partition(|rule| rule.connections == Connections::All);
        for spec in all.into_iter().chain(new) {
            let chain = base.get(spec.chain);
            if spec.connections == Connections::New && spec.chain == RuleChain::Input {
                add_neighbour_discovery(batch, chain, spec.ingress.as_deref())?;
            }
            let mut rule = Rule::new(chain);
            if let Some(name) = &spec.ingress {
                rule.add_expr(&nft_expr!(meta iifname));
                rule.add_expr(&nft_expr!(cmp == InterfaceName::Exact(cstring(name)?)));
            }
            if let Some(name) = &spec.egress {
                rule.add_expr(&nft_expr!(meta oifname));
                rule.add_expr(&nft_expr!(cmp == InterfaceName::Exact(cstring(name)?)));
            }
            if spec.connections == Connections::New {
                add_not_established(&mut rule);
            }
            rule.add_expr(&Verdict::Jump {
                chain: cstring(&dispatch_name(&spec.list, spec.address))?,
            });
            batch.add(&rule, MsgType::Add);
        }
        Ok(())
    }

    /// Accept IPv6 neighbour discovery (ICMPv6 types 133 to 137) ahead of a `new` rule.
    /// Conntrack leaves it untracked, so the rule would drop a listed neighbour's answers and
    /// with them every connection we open to it.
    fn add_neighbour_discovery(
        batch: &mut Batch,
        input: &Chain<'_>,
        ingress: Option<&str>,
    ) -> Result<(), BackendError> {
        use nftnl::expr::{
            Icmpv6HeaderField, InterfaceName, Payload, TransportHeaderField, Verdict,
        };
        let kind = Payload::Transport(TransportHeaderField::Icmpv6(Icmpv6HeaderField::Type));
        let mut rule = Rule::new(input);
        if let Some(name) = ingress {
            rule.add_expr(&nft_expr!(meta iifname));
            rule.add_expr(&nft_expr!(cmp == InterfaceName::Exact(cstring(name)?)));
        }
        rule.add_expr(&nft_expr!(meta nfproto));
        rule.add_expr(&nft_expr!(cmp == libc::NFPROTO_IPV6 as u8));
        rule.add_expr(&nft_expr!(meta l4proto));
        rule.add_expr(&nft_expr!(cmp == libc::IPPROTO_ICMPV6 as u8));
        rule.add_expr(&kind);
        rule.add_expr(&nft_expr!(cmp >= 133u8));
        rule.add_expr(&nft_expr!(cmp <= 137u8));
        rule.add_expr(&Verdict::Accept);
        batch.add(&rule, MsgType::Add);
        Ok(())
    }

    /// Match packets outside an established or related connection. New, invalid and untracked
    /// packets all match, so anything conntrack cannot vouch for is still checked.
    fn add_not_established(rule: &mut Rule<'_>) {
        use nftnl::expr::ct::States;
        let known = (States::ESTABLISHED | States::RELATED).bits();
        rule.add_expr(&nft_expr!(ct state));
        rule.add_expr(&nft_expr!(bitwise mask known, xor 0u32));
        rule.add_expr(&nft_expr!(cmp == 0u32));
    }

    fn add_dispatch_rules(
        batch: &mut Batch,
        chain: &Chain<'_>,
        generation: &ListGeneration,
        address: AddressField,
    ) -> Result<(), BackendError> {
        for ((name, family), set) in FAMILIES
            .into_iter()
            .zip([&generation.ipv4_set, &generation.ipv6_set])
        {
            let counter = cstring(&drop_counter_name(&generation.list, address, name))?;
            batch.add(
                &CounterObject::new(&counter, chain.get_table()),
                MsgType::Add,
            );
            add_lookup_rule(batch, chain, address, &cstring(set)?, &counter, family);
        }
        Ok(())
    }

    fn add_lookup_rule(
        batch: &mut Batch,
        chain: &Chain<'_>,
        address: AddressField,
        set_name: &CStr,
        counter: &CStr,
        family: u8,
    ) {
        use nftnl::expr::{Ipv4HeaderField, Ipv6HeaderField, NetworkHeaderField, Payload};
        let mut rule = Rule::new(chain);
        rule.add_expr(&nft_expr!(meta nfproto));
        rule.add_expr(&nft_expr!(cmp == family));
        let field = match (family as i32, address) {
            (libc::NFPROTO_IPV4, AddressField::Source) => {
                NetworkHeaderField::Ipv4(Ipv4HeaderField::Saddr)
            }
            (libc::NFPROTO_IPV4, AddressField::Destination) => {
                NetworkHeaderField::Ipv4(Ipv4HeaderField::Daddr)
            }
            (_, AddressField::Source) => NetworkHeaderField::Ipv6(Ipv6HeaderField::Saddr),
            (_, AddressField::Destination) => NetworkHeaderField::Ipv6(Ipv6HeaderField::Daddr),
        };
        rule.add_expr(&Payload::Network(field));
        rule.add_expr(&NamedLookup::new(set_name));
        rule.add_expr(&NamedCounter::new(counter));
        rule.add_expr(&nft_expr!(verdict drop));
        batch.add(&rule, MsgType::Add);
    }

    fn replace_rules(
        config: &Config,
        rules: &[RenderedRule],
        active: &ActiveGenerations,
    ) -> Result<(), BackendError> {
        let table_name = cstring(&config.nftables.table)?;
        let table = Table::new(&table_name, ProtoFamily::Inet);
        let base = BaseChains::new(config, &table);
        let dispatch = dispatch_chains(rules, &table)?;
        let mut batch = Batch::with_page_size(config.nftables.batch_page_bytes);
        for chain in base.iter().chain(dispatch.values()) {
            batch.add(chain, MsgType::Add);
            batch.add(&RuleFlush::new(chain), MsgType::Del);
        }
        add_base_rules(&mut batch, &base, rules)?;
        for ((list, address), chain) in &dispatch {
            if let Some(generation) = active.get(list) {
                add_dispatch_rules(&mut batch, chain, generation, *address)?;
            }
        }
        send_and_process(&batch.finalize())?;
        Ok(())
    }

    fn replace_dispatch(
        config: &Config,
        rules: &[RenderedRule],
        generation: &ListGeneration,
    ) -> Result<(), BackendError> {
        let table_name = cstring(&config.nftables.table)?;
        let table = Table::new(&table_name, ProtoFamily::Inet);
        let mut batch = Batch::with_page_size(config.nftables.batch_page_bytes);
        for ((list, address), chain) in dispatch_chains(rules, &table)? {
            if *list != generation.list {
                continue;
            }
            batch.add(&chain, MsgType::Add);
            batch.add(&RuleFlush::new(&chain), MsgType::Del);
            add_dispatch_rules(&mut batch, &chain, generation, address)?;
        }
        send_and_process(&batch.finalize())?;
        Ok(())
    }

    /// Delete unused chains, counters and sets. Chains go first because their rules refer to
    /// the others.
    fn remove_objects(
        config: &Config,
        chains: &[String],
        counters: &[String],
        sets: &[String],
    ) -> Result<(), BackendError> {
        if chains.is_empty() && counters.is_empty() && sets.is_empty() {
            return Ok(());
        }
        let table_name = cstring(&config.nftables.table)?;
        let table = Table::new(&table_name, ProtoFamily::Inet);
        let mut batch = Batch::with_page_size(config.nftables.batch_page_bytes);
        for name in chains {
            let chain = Chain::new(&cstring(name)?, &table);
            batch.add(&RuleFlush::new(&chain), MsgType::Del);
            batch.add(&chain, MsgType::Del);
        }
        for name in counters {
            batch.add(&CounterObject::new(&cstring(name)?, &table), MsgType::Del);
        }
        for name in sets {
            let name = cstring(name)?;
            if generation_family(&name.to_string_lossy()) == Some(libc::NFPROTO_IPV6 as u8) {
                let set = IntervalSet::<Ipv6Addr>::existing(&name, &table);
                batch.add(&ExistingSetMessage::new(set.as_set()), MsgType::Del);
            } else {
                let set = IntervalSet::<Ipv4Addr>::existing(&name, &table);
                batch.add(&ExistingSetMessage::new(set.as_set()), MsgType::Del);
            }
        }
        send_and_process(&batch.finalize())?;
        Ok(())
    }

    /// The address family of a set made by `begin_stage`; `None` for any other name.
    fn generation_family(name: &str) -> Option<u8> {
        let (rest, generation) = name.rsplit_once("_g")?;
        u64::from_str_radix(generation, 16).ok()?;
        match rest.rsplit_once('_')?.1 {
            "v4" => Some(libc::NFPROTO_IPV4 as u8),
            "v6" => Some(libc::NFPROTO_IPV6 as u8),
            _ => None,
        }
    }

    fn is_dispatch(name: &str) -> bool {
        PREVIOUS_CHAINS.contains(&name)
            || name
                .rsplit_once('_')
                .is_some_and(|(_, address)| ADDRESSES.iter().any(|known| known.name() == address))
    }

    fn is_drop_counter(name: &str) -> bool {
        FAMILIES
            .iter()
            .any(|(family, _)| name.ends_with(&format!("_{family}_drops")))
    }

    fn send_and_process(batch: &FinalizedBatch) -> io::Result<()> {
        let socket = mnl::Socket::new(mnl::Bus::Netfilter)?;
        let portid = socket.portid();
        socket.send_all(batch)?;
        let mut buffer = AlignedNetlinkBuffer::new(nftnl::nft_nlmsg_maxsize() as usize);
        let mut seqs = batch.sequence_numbers();
        while !seqs.is_empty() {
            for message in socket.recv(buffer.as_bytes_mut())? {
                let message = message?;
                let seq = seqs.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "unexpected netlink ACK")
                })?;
                mnl::cb_run(message, seq, portid)?;
            }
        }
        Ok(())
    }

    fn table_names() -> io::Result<BTreeSet<String>> {
        fn collect(
            message: &libc::nlmsghdr,
            state: &mut (BTreeSet<String>, Option<io::Error>),
        ) -> libc::c_int {
            match TableInfo::parse(message).and_then(|value| value.name()) {
                Ok(name) => {
                    state.0.insert(name);
                    mnl::mnl_sys::MNL_CB_OK
                }
                Err(error) => {
                    state.1 = Some(error);
                    mnl::mnl_sys::MNL_CB_ERROR
                }
            }
        }
        let request = NetlinkRequest::table_dump(1)?;
        dump(request, collect, (BTreeSet::new(), None)).map(|state| state.0)
    }

    fn chain_inventory(table: &str) -> io::Result<BTreeSet<String>> {
        fn collect(
            message: &libc::nlmsghdr,
            state: &mut (String, BTreeSet<String>, Option<io::Error>),
        ) -> libc::c_int {
            match ChainInfo::parse(message).and_then(|chain| Ok((chain.table()?, chain.name()?))) {
                Ok((table, name)) => {
                    if table == state.0 {
                        state.1.insert(name);
                    }
                    mnl::mnl_sys::MNL_CB_OK
                }
                Err(error) => {
                    state.2 = Some(error);
                    mnl::mnl_sys::MNL_CB_ERROR
                }
            }
        }
        let request = NetlinkRequest::chain_dump(1)?;
        dump(request, collect, (table.to_owned(), BTreeSet::new(), None)).map(|state| state.1)
    }

    fn set_inventory(table: &str) -> io::Result<BTreeMap<String, Option<u32>>> {
        fn collect(
            message: &libc::nlmsghdr,
            state: &mut (String, BTreeMap<String, Option<u32>>, Option<io::Error>),
        ) -> libc::c_int {
            let count = SetInfo::count(message);
            match SetInfo::parse(message)
                .and_then(|value| Ok((value.table()?, value.name()?, count)))
            {
                Ok((table, name, count)) => {
                    if table == state.0 {
                        state.1.insert(name, count);
                    }
                    mnl::mnl_sys::MNL_CB_OK
                }
                Err(error) => {
                    state.2 = Some(error);
                    mnl::mnl_sys::MNL_CB_ERROR
                }
            }
        }
        let request = NetlinkRequest::set_dump(1)?;
        dump(request, collect, (table.to_owned(), BTreeMap::new(), None)).map(|state| state.1)
    }

    fn counter_inventory(table: &str) -> io::Result<Vec<CounterInfo>> {
        fn collect(message: &libc::nlmsghdr, state: &mut CounterDump) -> libc::c_int {
            match CounterInfo::parse(message) {
                Ok(Some(counter)) => {
                    if counter.table == state.table {
                        state.counters.push(counter);
                    }
                    mnl::mnl_sys::MNL_CB_OK
                }
                Ok(None) => mnl::mnl_sys::MNL_CB_OK,
                Err(error) => {
                    state.error = Some(error);
                    mnl::mnl_sys::MNL_CB_ERROR
                }
            }
        }
        let request = NetlinkRequest::object_dump(1)?;
        let state = CounterDump {
            table: table.to_owned(),
            counters: Vec::new(),
            error: None,
        };
        dump(request, collect, state).map(|state| state.counters)
    }

    struct CounterDump {
        table: String,
        counters: Vec<CounterInfo>,
        error: Option<io::Error>,
    }

    trait DumpState {
        fn take_error(&mut self) -> Option<io::Error>;
    }
    impl DumpState for (BTreeSet<String>, Option<io::Error>) {
        fn take_error(&mut self) -> Option<io::Error> {
            self.1.take()
        }
    }
    impl<T> DumpState for (String, T, Option<io::Error>) {
        fn take_error(&mut self) -> Option<io::Error> {
            self.2.take()
        }
    }
    impl DumpState for CounterDump {
        fn take_error(&mut self) -> Option<io::Error> {
            self.error.take()
        }
    }
    fn dump<S: DumpState>(
        request: NetlinkRequest,
        callback: fn(&libc::nlmsghdr, &mut S) -> libc::c_int,
        mut state: S,
    ) -> io::Result<S> {
        let socket = mnl::Socket::new(mnl::Bus::Netfilter)?;
        let portid = socket.portid();
        socket.send(request.as_bytes())?;
        let mut buffer = AlignedNetlinkBuffer::new(nftnl::nft_nlmsg_maxsize() as usize);
        loop {
            let len = socket.recv_raw(buffer.as_bytes_mut())?;
            let result = mnl::cb_run2(buffer.prefix(len)?, 1, portid, callback, &mut state);
            if let Some(error) = state.take_error() {
                return Err(error);
            }
            if matches!(result?, mnl::CbResult::Stop) {
                return Ok(state);
            }
        }
    }

    fn flowtable_conflicts(
        protected: &BTreeSet<String>,
        hardware_only: bool,
    ) -> io::Result<BTreeSet<String>> {
        #[derive(Default)]
        struct State {
            devices: BTreeSet<String>,
            hardware_only: bool,
            error: Option<io::Error>,
        }
        fn collect(message: &libc::nlmsghdr, state: &mut State) -> libc::c_int {
            match Flowtable::parse(message) {
                Ok(value) => {
                    if !state.hardware_only || value.hardware_offload() {
                        match value.device_names() {
                            Ok(values) => state.devices.extend(values),
                            Err(error) => {
                                state.error = Some(error);
                                return mnl::mnl_sys::MNL_CB_ERROR;
                            }
                        }
                    }
                    mnl::mnl_sys::MNL_CB_OK
                }
                Err(error) => {
                    state.error = Some(error);
                    mnl::mnl_sys::MNL_CB_ERROR
                }
            }
        }
        let request = NetlinkRequest::flowtable_dump(1)?;
        let socket = mnl::Socket::new(mnl::Bus::Netfilter)?;
        let portid = socket.portid();
        socket.send(request.as_bytes())?;
        let mut buffer = AlignedNetlinkBuffer::new(nftnl::nft_nlmsg_maxsize() as usize);
        let mut state = State {
            hardware_only,
            ..State::default()
        };
        loop {
            let len = socket.recv_raw(buffer.as_bytes_mut())?;
            let result = mnl::cb_run2(buffer.prefix(len)?, 1, portid, collect, &mut state);
            if let Some(error) = state.error.take() {
                return Err(error);
            }
            if matches!(result?, mnl::CbResult::Stop) {
                break;
            }
        }
        Ok(state.devices.intersection(protected).cloned().collect())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::{BufReader, BufWriter, Write};
        #[test]
        fn recognizes_only_objects_cidrwall_makes() {
            let v4 = Some(libc::NFPROTO_IPV4 as u8);
            let v6 = Some(libc::NFPROTO_IPV6 as u8);
            for (name, family) in [
                ("hostile_v4_g000000000000000a", v4),
                ("hostile_v6_g000000000000000a", v6),
                ("in_v6_g0000000000000001", v6),
                // A list may itself be called after a family.
                ("a_v6_b_v4_g0000000000000001", v4),
                ("mine_v4", None),
                ("my_group", None),
                (LAYOUT_MARKER, None),
            ] {
                assert_eq!(generation_family(name), family, "{name}");
            }
            let list = "a_source".parse().unwrap();
            for address in ADDRESSES {
                assert!(is_dispatch(&dispatch_name(&list, address)));
                assert!(is_drop_counter(&drop_counter_name(&list, address, "ipv6")));
            }
            assert!(is_dispatch("inbound_dispatch") && is_drop_counter("inbound_ipv4_drops"));
            for name in ["input", "forward", "output", "mine"] {
                assert!(!is_dispatch(name) && !is_drop_counter(name), "{name}");
            }
        }

        #[test]
        fn bounded_chunk_serialization_spans_pages() {
            let table = Table::new(c"page-test", ProtoFamily::Inet);
            let mut set = interval_set::<Ipv4Addr>(c"addresses", 1, &table);
            for value in 0..50_000u32 {
                set.add_range(
                    &Ipv4Addr::from(value * 2),
                    Some(&Ipv4Addr::from(value * 2 + 1)),
                )
                .unwrap();
            }
            let mut batch = Batch::with_page_size(65_536);
            batch.add_iter(
                set.as_set().elems_iter().map(ExistingElements::new),
                MsgType::Add,
            );
            assert!(batch.finalize().iter().count() > 1);
        }

        /// Run with:
        /// cargo test --release netlink::native::tests::streams_4_2m_entries_under_256_mib -- --ignored --exact --nocapture
        #[test]
        #[ignore = "release-mode 4.2-million-entry RSS validation"]
        fn streams_4_2m_entries_under_256_mib() {
            const ENTRY_COUNT: u32 = 4_228_762;
            const BOUNDARY_LIMIT: usize = 2_000;
            let file = tempfile::NamedTempFile::new().unwrap();
            {
                let mut writer = BufWriter::new(file.as_file());
                for index in 0..ENTRY_COUNT {
                    writeln!(writer, "{}/32", Ipv4Addr::from(index * 2)).unwrap();
                }
                writer.flush().unwrap();
            }
            let reader = BufReader::new(std::fs::File::open(file.path()).unwrap());
            let table = Table::new(c"rss-test", ProtoFamily::Inet);
            let mut chunks = 0u64;
            let stats = crate::blocklist::stream_chunks(reader, BOUNDARY_LIMIT, |intervals| {
                let mut set = interval_set::<Ipv4Addr>(c"addresses", 1, &table);
                let mut boundaries = 0usize;
                for interval in intervals {
                    let AddressInterval::V4 { first, after_last } = interval else {
                        panic!("IPv4 test data produced an IPv6 interval");
                    };
                    set.add_range(first, after_last.as_ref())?;
                    boundaries += interval.boundary_elements();
                }
                assert!(boundaries <= BOUNDARY_LIMIT);
                let mut batch = Batch::with_page_size(128 * 1024);
                batch.add_iter(
                    set.as_set().elems_iter().map(ExistingElements::new),
                    MsgType::Add,
                );
                let serialized: usize = batch.finalize().iter().map(<[u8]>::len).sum();
                assert!(serialized > 0);
                chunks += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(stats.cidrs, u64::from(ENTRY_COUNT));
            assert_eq!(stats.ipv4_boundaries, u64::from(ENTRY_COUNT) * 2);
            assert!(chunks > 1);
            #[cfg(target_os = "linux")]
            {
                const BUDGET_KIB: u64 = 256 * 1024;
                let status = std::fs::read_to_string("/proc/self/status").unwrap();
                let peak_kib = status
                    .lines()
                    .find_map(|line| line.strip_prefix("VmHWM:"))
                    .and_then(|value| value.split_whitespace().next())
                    .unwrap()
                    .parse::<u64>()
                    .unwrap();
                eprintln!("cidrwall scale-test peak RSS: {peak_kib} KiB");
                assert!(
                    peak_kib < BUDGET_KIB,
                    "peak RSS {peak_kib} KiB exceeded 256 MiB"
                );
            }
        }
    }
}

#[cfg(test)]
pub mod test_backend {
    use super::*;
    use std::collections::VecDeque;
    #[derive(Default)]
    pub struct MemoryBackend {
        pub layout: Option<LayoutStatus>,
        pub chunks: Vec<usize>,
        pub active: Option<ActiveGenerations>,
        pub fail_next: bool,
        pub generation: u64,
        pub health: Option<Health>,
        pub health_sequence: VecDeque<Health>,
        pub repairs: usize,
        pub activations: Vec<ListName>,
        pub cleanups: Vec<ActiveGenerations>,
        pub flowtable_interfaces: BTreeSet<String>,
        pub hardware_flowtable_interfaces: BTreeSet<String>,
    }
    impl Backend for MemoryBackend {
        fn cleanup(&mut self, _: &Config) -> Result<(), BackendError> {
            self.layout = None;
            self.active = None;
            Ok(())
        }
        fn layout_status(&mut self, _: &Config) -> Result<LayoutStatus, BackendError> {
            Ok(self.layout.unwrap_or(LayoutStatus::Absent))
        }
        fn bootstrap(&mut self, _: &Config, _: &[RenderedRule]) -> Result<(), BackendError> {
            self.layout = Some(LayoutStatus::Current);
            Ok(())
        }
        fn begin_stage(
            &mut self,
            _: &Config,
            list: &ListName,
        ) -> Result<ListGeneration, BackendError> {
            self.generation += 1;
            Ok(ListGeneration {
                list: list.clone(),
                ipv4_set: format!("v4-{}", self.generation),
                ipv6_set: format!("v6-{}", self.generation),
                ipv4_intervals: 0,
                ipv6_intervals: 0,
                ipv4_boundaries: 0,
                ipv6_boundaries: 0,
                source_cidrs: 0,
            })
        }
        fn populate(
            &mut self,
            _: &Config,
            _: &ListGeneration,
            intervals: &[AddressInterval],
        ) -> Result<(), BackendError> {
            self.chunks
                .push(intervals.iter().map(|v| v.boundary_elements()).sum());
            if std::mem::take(&mut self.fail_next) {
                return Err(std::io::Error::other("injected chunk error").into());
            }
            Ok(())
        }
        fn activate_initial(
            &mut self,
            _: &Config,
            _: &[RenderedRule],
            active: &ActiveGenerations,
        ) -> Result<(), BackendError> {
            if std::mem::take(&mut self.fail_next) {
                return Err(std::io::Error::other("injected activation error").into());
            }
            self.active = Some(active.clone());
            Ok(())
        }
        fn activate_list(
            &mut self,
            _: &Config,
            _: &[RenderedRule],
            generation: &ListGeneration,
        ) -> Result<(), BackendError> {
            if std::mem::take(&mut self.fail_next) {
                return Err(std::io::Error::other("injected activation error").into());
            }
            let active = self.active.as_mut().unwrap();
            active.set(generation.clone());
            self.activations.push(generation.list.clone());
            Ok(())
        }
        fn discard(&mut self, _: &Config, _: &ListGeneration) -> Result<(), BackendError> {
            Ok(())
        }
        fn cleanup_obsolete(
            &mut self,
            _: &Config,
            _: &[RenderedRule],
            active: &ActiveGenerations,
        ) -> Result<(), BackendError> {
            self.cleanups.push(active.clone());
            Ok(())
        }
        fn health(&mut self, _: &Config, _: &ActiveGenerations) -> Result<Health, BackendError> {
            Ok(self
                .health_sequence
                .pop_front()
                .or_else(|| self.health.clone())
                .unwrap_or(Health::Healthy))
        }
        fn repair_rules(
            &mut self,
            _: &Config,
            _: &[RenderedRule],
            _: &ActiveGenerations,
        ) -> Result<(), BackendError> {
            self.repairs += 1;
            Ok(())
        }
        fn flowtable_conflicts(
            &mut self,
            protected: &BTreeSet<String>,
        ) -> Result<BTreeSet<String>, BackendError> {
            Ok(self
                .flowtable_interfaces
                .intersection(protected)
                .cloned()
                .collect())
        }
        fn hardware_flowtable_conflicts(
            &mut self,
            protected: &BTreeSet<String>,
        ) -> Result<BTreeSet<String>, BackendError> {
            Ok(self
                .hardware_flowtable_interfaces
                .intersection(protected)
                .cloned()
                .collect())
        }
    }
}
