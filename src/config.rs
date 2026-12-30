use crate::{
    rules::AddressField,
    zones::{Chain, ResolvedRule, Zones},
};
use anyhow::{Context, Result, bail};
use clap::{Parser, ValueEnum};
use serde::{Deserialize, Deserializer};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

#[derive(Debug, Parser)]
#[command(version, about)]
pub struct Cli {
    #[arg(
        long,
        env = "CIDRWALL_CONFIG",
        default_value = "/etc/cidrwall/cidrwall.toml"
    )]
    pub config: PathBuf,
    #[arg(long, env = "CIDRWALL_ZONES")]
    pub zones: Option<PathBuf>,
    /// Set a list's file, adding to or replacing `[lists]`. Repeat or comma-separate for several.
    #[arg(
        long,
        env = "CIDRWALL_LIST",
        value_name = "NAME=PATH",
        value_parser = parse_list,
        value_delimiter = ','
    )]
    pub list: Vec<(ListName, PathBuf)>,
    #[arg(long, env = "CIDRWALL_TABLE")]
    pub table: Option<String>,
    #[arg(long, env = "CIDRWALL_PRIORITY")]
    pub priority: Option<i32>,
    #[arg(long, env = "CIDRWALL_DEBOUNCE_MS")]
    pub debounce_ms: Option<u64>,
    #[arg(long, env = "CIDRWALL_RECONCILE_SECS")]
    pub reconcile_secs: Option<u64>,
    #[arg(long, env = "CIDRWALL_ALLOW_FLOWTABLE_BYPASS")]
    pub allow_flowtable_bypass: Option<bool>,
    #[arg(long, env = "CIDRWALL_POPULATE_BATCH_ELEMENTS")]
    pub populate_batch_elements: Option<u32>,
    /// Repeat or comma-separate to listen on several addresses.
    #[arg(long, env = "CIDRWALL_METRICS_LISTEN", value_delimiter = ',')]
    pub metrics_listen: Vec<SocketAddr>,
    /// Write a JSON status file here.
    #[arg(long, env = "CIDRWALL_STATUS_FILE")]
    pub status_file: Option<PathBuf>,
    #[arg(long, help = "Validate configuration and print the resolved rules")]
    pub check: bool,
    #[arg(
        long,
        value_enum,
        conflicts_with = "check",
        help = "Remove owned kernel state and exit"
    )]
    pub cleanup: Option<CleanupTarget>,
}

fn parse_list(value: &str) -> Result<(ListName, PathBuf)> {
    let (name, path) = value.split_once('=').context("expected NAME=PATH")?;
    if path.is_empty() {
        bail!("expected a path after {name}=")
    }
    Ok((name.parse()?, path.into()))
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum CleanupTarget {
    Xdp,
    Tc,
    Nftables,
    All,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub files: Files,
    /// List files by name. Rules refer to the names.
    #[serde(default)]
    pub lists: BTreeMap<ListName, PathBuf>,
    #[serde(default)]
    pub zones: Option<Zones>,
    #[serde(default)]
    pub nftables: Nftables,
    #[serde(default)]
    pub xdp: Xdp,
    #[serde(default)]
    pub tc: Tc,
    #[serde(default)]
    pub runtime: Runtime,
    #[serde(default)]
    pub metrics: Metrics,
    #[serde(default)]
    pub status: Status,
    #[serde(default)]
    pub rules: Rules,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Files {
    #[serde(default)]
    pub zones: Option<PathBuf>,
}

/// A list's name. It becomes part of nftables object names, so it is limited to what `nft`
/// accepts there.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(try_from = "String")]
pub struct ListName(String);

const MAX_LIST_NAME: usize = 32;

impl ListName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ListName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl TryFrom<String> for ListName {
    type Error = anyhow::Error;

    fn try_from(name: String) -> Result<Self> {
        let valid = |byte: u8| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-');
        if name.len() > MAX_LIST_NAME
            || !name.starts_with(|first: char| first.is_ascii_lowercase())
            || !name.bytes().all(valid)
        {
            bail!(
                "invalid list name {name:?}: use 1 to {MAX_LIST_NAME} of a-z, 0-9, _ and -, starting with a letter"
            )
        }
        Ok(Self(name))
    }
}

impl FromStr for ListName {
    type Err = anyhow::Error;

    fn from_str(name: &str) -> Result<Self> {
        name.to_owned().try_into()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Nftables {
    pub table: String,
    pub priority: i32,
    pub allow_flowtable_bypass: bool,
    pub batch_page_bytes: u32,
    pub populate_batch_elements: u32,
    pub cleanup_on_exit: bool,
}
impl Default for Nftables {
    fn default() -> Self {
        Self {
            table: "cidrwall".into(),
            priority: -5,
            allow_flowtable_bypass: false,
            batch_page_bytes: 128 * 1024,
            populate_batch_elements: 2_000,
            cleanup_on_exit: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Xdp {
    pub mode: XdpMode,
    pub pin_path: PathBuf,
    pub ipv4_max_entries: u32,
    pub ipv6_max_entries: u32,
    pub allow_nftables_overlap: bool,
    /// Capacity of the flow table used by rules with `udp = "track"`.
    pub flow_max_entries: u32,
    /// Idle time after which a flow that was answered is forgotten.
    pub flow_timeout_secs: u64,
    /// The same for a flow that was never answered, if shorter.
    pub flow_unreplied_timeout_secs: u64,
    pub allow_hardware_flowtable_bypass: bool,
    pub cleanup_on_exit: bool,
    pub rules: Vec<XdpRule>,
}

impl Default for Xdp {
    fn default() -> Self {
        Self {
            mode: XdpMode::Auto,
            pin_path: "/sys/fs/bpf/cidrwall".into(),
            ipv4_max_entries: 5_000_000,
            ipv6_max_entries: 5_000_000,
            allow_nftables_overlap: false,
            flow_max_entries: 65_536,
            flow_timeout_secs: 180,
            flow_unreplied_timeout_secs: 30,
            allow_hardware_flowtable_bypass: false,
            cleanup_on_exit: false,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum XdpMode {
    #[default]
    Auto,
    Native,
    Generic,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XdpRule {
    pub list: ListName,
    pub ingress_zones: Vec<String>,
    #[serde(default)]
    pub connections: Connections,
    #[serde(default)]
    pub udp: Option<UdpFilter>,
}

impl XdpRule {
    fn filter(&self) -> Result<XdpFilter> {
        Ok(match (self.connections, self.udp) {
            (Connections::All, None) => XdpFilter::All,
            (Connections::New, Some(UdpFilter::Track)) => XdpFilter::NewTracked,
            (Connections::New, Some(UdpFilter::Nftables)) => XdpFilter::NewWithNftables,
            (Connections::New, None) => bail!(
                "XDP rules with connections = \"new\" must set udp = \"track\" or udp = \"nftables\""
            ),
            (Connections::All, Some(_)) => {
                bail!("udp is only valid on XDP rules with connections = \"new\"")
            }
        })
    }
}

/// Which packets from a listed address a rule drops.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Connections {
    /// Every packet, including replies to connections opened from our side.
    #[default]
    All,
    /// Only packets that start a connection.
    New,
}

/// How an XDP rule recognizes replies in UDP and other protocols that do not mark them.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UdpFilter {
    /// Record outgoing flows in eBPF and accept only their replies.
    Track,
    /// Pass the packet to a cidrwall nftables rule, which uses the kernel's conntrack.
    Nftables,
}

/// The filter an XDP rule applies to one list's addresses on an interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpFilter {
    All,
    NewTracked,
    NewWithNftables,
}

impl XdpFilter {
    /// Suffix for the `--check` listing; empty for the default filter.
    pub fn describe(self) -> &'static str {
        match self {
            Self::All => "",
            Self::NewTracked => " connections=new udp=track",
            Self::NewWithNftables => " connections=new udp=nftables",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tc {
    pub pin_path: PathBuf,
    pub ipv4_max_entries: u32,
    pub ipv6_max_entries: u32,
    pub attach_order: TcAttachOrder,
    pub allow_nftables_overlap: bool,
    pub allow_hardware_flowtable_bypass: bool,
    pub cleanup_on_exit: bool,
    pub rules: Vec<TcRule>,
}

impl Default for Tc {
    fn default() -> Self {
        Self {
            pin_path: "/sys/fs/bpf/cidrwall-tc".into(),
            ipv4_max_entries: 5_000_000,
            ipv6_max_entries: 5_000_000,
            attach_order: TcAttachOrder::First,
            allow_nftables_overlap: false,
            allow_hardware_flowtable_bypass: false,
            cleanup_on_exit: false,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TcAttachOrder {
    #[default]
    First,
    Last,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcRule {
    pub list: ListName,
    pub egress_zones: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Runtime {
    pub debounce_ms: u64,
    pub reconcile_secs: u64,
}
impl Default for Runtime {
    fn default() -> Self {
        Self {
            debounce_ms: 500,
            reconcile_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Metrics {
    /// Addresses for the Prometheus `/metrics` listener, as one address or a list; disabled when
    /// empty.
    #[serde(deserialize_with = "one_or_many")]
    pub listen: Vec<SocketAddr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Status {
    /// JSON status file, rewritten every `interval_secs`; disabled when unset.
    pub file: Option<PathBuf>,
    pub interval_secs: u64,
}
impl Default for Status {
    fn default() -> Self {
        Self {
            file: None,
            interval_secs: 5,
        }
    }
}

fn one_or_many<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<SocketAddr>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(SocketAddr),
        Many(Vec<SocketAddr>),
    }
    Ok(match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(address) => vec![address],
        OneOrMany::Many(addresses) => addresses,
    })
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    pub input: Vec<RuleMapping>,
    pub forward: Vec<RuleMapping>,
    pub output: Vec<RuleMapping>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMapping {
    pub list: ListName,
    /// Which address to look up. `input` defaults to the source and `output` to the destination.
    #[serde(default, rename = "match")]
    pub address: Option<AddressField>,
    #[serde(default)]
    pub ingress_zones: Vec<String>,
    #[serde(default)]
    pub egress_zones: Vec<String>,
    #[serde(default)]
    pub connections: Connections,
}

/// Lists that XDP or TC can tell apart, which is the number of bits in a map value.
const MAX_EBPF_LISTS: usize = 8;
const MAX_FLOW_TIMEOUT_SECS: u64 = 86_400;

impl Config {
    pub fn load(cli: &Cli) -> Result<Self> {
        let text = std::fs::read_to_string(&cli.config)
            .with_context(|| format!("read {}", cli.config.display()))?;
        let mut value =
            Self::parse(&text).with_context(|| format!("parse {}", cli.config.display()))?;
        if let Some(v) = &cli.zones {
            value.files.zones = Some(v.clone());
            value.zones = None;
        }
        value.lists.extend(cli.list.iter().cloned());
        if let Some(v) = &cli.table {
            value.nftables.table = v.clone();
        }
        if let Some(v) = cli.priority {
            value.nftables.priority = v;
        }
        if let Some(v) = cli.debounce_ms {
            value.runtime.debounce_ms = v;
        }
        if let Some(v) = cli.reconcile_secs {
            value.runtime.reconcile_secs = v;
        }
        if let Some(v) = cli.allow_flowtable_bypass {
            value.nftables.allow_flowtable_bypass = v;
        }
        if let Some(v) = cli.populate_batch_elements {
            value.nftables.populate_batch_elements = v;
        }
        if !cli.metrics_listen.is_empty() {
            value.metrics.listen.clone_from(&cli.metrics_listen);
        }
        if let Some(file) = &cli.status_file {
            value.status.file = Some(file.clone());
        }
        value.validate(cli.cleanup.is_some())?;
        Ok(value)
    }

    fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|error| {
            let old = ["blocklist", "inbound", "outbound"]
                .iter()
                .any(|key| error.message().contains(&format!("unknown field `{key}`")));
            let error = anyhow::Error::from(error);
            if old {
                error.context(
                    "this configuration predates named lists: define each file under [lists] and use list = \"name\" in rules (see \"Upgrading\" in the README)",
                )
            } else {
                error
            }
        })
    }

    pub fn validate(&self, cleanup: bool) -> Result<()> {
        if self.nftables.table.is_empty()
            || self
                .nftables
                .table
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        {
            bail!("invalid nftables table name")
        }
        if self.runtime.debounce_ms == 0 || self.runtime.reconcile_secs == 0 {
            bail!("debounce and reconciliation intervals must be non-zero")
        }
        if self.nftables.batch_page_bytes < 64 * 1024 {
            bail!("batch_page_bytes must be at least 65536")
        }
        if self.nftables.populate_batch_elements == 0 {
            bail!("populate_batch_elements must be non-zero")
        }
        let mut listen = BTreeSet::new();
        if let Some(address) = self
            .metrics
            .listen
            .iter()
            .find(|address| !listen.insert(*address))
        {
            bail!("metrics.listen contains {address} more than once")
        }
        if self
            .status
            .file
            .as_ref()
            .is_some_and(|file| !file.is_absolute())
        {
            bail!("status.file must be an absolute path")
        }
        if self.status.interval_secs == 0 {
            bail!("status.interval_secs must be non-zero")
        }
        if self.xdp.ipv4_max_entries == 0 || self.xdp.ipv6_max_entries == 0 {
            bail!("XDP map capacities must be non-zero")
        }
        if self.xdp.flow_max_entries == 0 {
            bail!("xdp.flow_max_entries must be non-zero")
        }
        // The upper bound keeps the timeout representable in nanoseconds.
        for (name, seconds) in [
            ("flow_timeout_secs", self.xdp.flow_timeout_secs),
            (
                "flow_unreplied_timeout_secs",
                self.xdp.flow_unreplied_timeout_secs,
            ),
        ] {
            if !(1..=MAX_FLOW_TIMEOUT_SECS).contains(&seconds) {
                bail!("xdp.{name} must be between 1 and {MAX_FLOW_TIMEOUT_SECS}")
            }
        }
        if self.xdp.pin_path.as_os_str().is_empty() || !self.xdp.pin_path.is_absolute() {
            bail!("xdp.pin_path must be an absolute path")
        }
        if self.tc.ipv4_max_entries == 0 || self.tc.ipv6_max_entries == 0 {
            bail!("TC map capacities must be non-zero")
        }
        if self.tc.pin_path.as_os_str().is_empty() || !self.tc.pin_path.is_absolute() {
            bail!("tc.pin_path must be an absolute path")
        }
        if self.tc.pin_path == self.xdp.pin_path {
            bail!("tc.pin_path and xdp.pin_path must be different")
        }
        if cleanup {
            return Ok(());
        }
        if self.rules.input.is_empty()
            && self.rules.forward.is_empty()
            && self.rules.output.is_empty()
            && self.xdp.rules.is_empty()
            && self.tc.rules.is_empty()
        {
            bail!("at least one rule mapping is required")
        }
        for rule in &self.xdp.rules {
            if rule.ingress_zones.is_empty() {
                bail!("XDP rules require at least one ingress zone")
            }
            rule.filter()?;
        }
        for rule in &self.tc.rules {
            if rule.egress_zones.is_empty() {
                bail!("TC rules require at least one egress zone")
            }
        }
        for list in self.used_lists() {
            let path = self.lists.get(&list).with_context(|| {
                format!("a rule uses list {list}, which [lists] does not define")
            })?;
            if path.file_name().is_none() {
                bail!("lists.{list} must name a file")
            }
        }
        for (backend, lists) in [("XDP", self.xdp_lists()), ("TC", self.tc_lists())] {
            if lists.len() > MAX_EBPF_LISTS {
                bail!(
                    "{backend} rules use {} lists; the limit is {MAX_EBPF_LISTS}",
                    lists.len()
                )
            }
        }
        match (&self.files.zones, &self.zones) {
            (None, None) => bail!("zones must be defined in [zones] or [files].zones"),
            (Some(_), Some(_)) => {
                bail!("zones must be defined in only one of [zones] or [files].zones")
            }
            _ => {}
        }
        let zones = self.load_zones()?;
        let rules = self.resolve_rules(&zones)?;
        self.validate_xdp_overlap(&zones, &rules)?;
        self.validate_tc_overlap(&zones, &rules)
    }

    /// Check every list that both XDP and nftables match by source on one interface.
    fn validate_xdp_overlap(&self, zones: &Zones, rules: &[ResolvedRule]) -> Result<()> {
        for ((interface, list), filter) in self.resolve_xdp_filters(zones)? {
            let mut covered = BTreeSet::new();
            for rule in rules {
                if rule.list != list
                    || rule.address != AddressField::Source
                    || !matches!(rule.chain, Chain::Input | Chain::Forward)
                    || !(rule.ingress.is_empty() || rule.ingress.contains(&interface))
                {
                    continue;
                }
                if filter != XdpFilter::All && rule.connections == Connections::All {
                    bail!(
                        "an nftables rule for list {list} on {interface} drops every packet, including the replies its XDP rule lets through; set connections = \"new\" on both"
                    )
                }
                if filter == XdpFilter::NewWithNftables {
                    covered.insert(rule.chain);
                } else if !self.xdp.allow_nftables_overlap {
                    bail!(
                        "XDP and nftables rules for list {list} overlap on ingress interface {interface}; set xdp.allow_nftables_overlap = true to allow this"
                    )
                }
            }
            if filter != XdpFilter::NewWithNftables {
                continue;
            }
            if covered.is_empty() {
                bail!(
                    "the XDP rule for list {list} on {interface} leaves UDP to nftables, but no nftables input or forward rule matches that list's sources there"
                )
            }
            for (chain, name) in [(Chain::Input, "input"), (Chain::Forward, "forward")] {
                if !covered.contains(&chain) {
                    log::warn!(
                        "the XDP rule for list {list} on {interface} leaves UDP to nftables, but no {name} rule covers it; cidrwall will not filter that UDP traffic"
                    );
                }
            }
        }
        Ok(())
    }

    /// Check every list that both TC and nftables match by destination on one interface.
    fn validate_tc_overlap(&self, zones: &Zones, rules: &[ResolvedRule]) -> Result<()> {
        let interfaces = self.resolve_tc_lists(zones)?;
        if !self.tc.rules.is_empty() && interfaces.is_empty() {
            bail!("TC rules must resolve to at least one egress interface")
        }
        if self.tc.allow_nftables_overlap {
            return Ok(());
        }
        for (interface, lists) in &interfaces {
            for rule in rules {
                if lists.contains(&rule.list)
                    && rule.address == AddressField::Destination
                    && matches!(rule.chain, Chain::Output | Chain::Forward)
                    && (rule.egress.is_empty() || rule.egress.contains(interface))
                {
                    bail!(
                        "TC and nftables rules for list {} overlap on egress interface {interface}; set tc.allow_nftables_overlap = true to allow this",
                        rule.list
                    )
                }
            }
        }
        Ok(())
    }

    pub fn debounce(&self) -> Duration {
        Duration::from_millis(self.runtime.debounce_ms)
    }

    pub fn list_path(&self, list: &ListName) -> Result<&Path> {
        self.lists
            .get(list)
            .map(PathBuf::as_path)
            .with_context(|| format!("list {list} is not defined"))
    }

    /// Lists used by any rule.
    pub fn used_lists(&self) -> BTreeSet<ListName> {
        let mut lists = self.nftables_lists();
        lists.extend(self.xdp_lists());
        lists.extend(self.tc_lists());
        lists
    }

    pub fn nftables_lists(&self) -> BTreeSet<ListName> {
        let Rules {
            input,
            forward,
            output,
        } = &self.rules;
        let rules = input.iter().chain(forward).chain(output);
        rules.map(|rule| rule.list.clone()).collect()
    }

    /// Lists used by XDP rules. Their order gives each one its bit in the maps.
    pub fn xdp_lists(&self) -> BTreeSet<ListName> {
        self.xdp
            .rules
            .iter()
            .map(|rule| rule.list.clone())
            .collect()
    }

    /// Lists used by TC rules, ordered as for XDP.
    pub fn tc_lists(&self) -> BTreeSet<ListName> {
        self.tc.rules.iter().map(|rule| rule.list.clone()).collect()
    }

    /// Whether any XDP rule records outgoing flows.
    pub fn tracks_flows(&self) -> bool {
        self.xdp
            .rules
            .iter()
            .any(|rule| rule.udp == Some(UdpFilter::Track))
    }

    /// The filter for each interface and list that XDP rules cover.
    pub fn resolve_xdp_filters(
        &self,
        zones: &Zones,
    ) -> Result<BTreeMap<(String, ListName), XdpFilter>> {
        let mut filters = BTreeMap::new();
        for rule in &self.xdp.rules {
            let filter = rule.filter()?;
            for interface in zones.interfaces(&rule.ingress_zones)? {
                let key = (interface, rule.list.clone());
                if filters.get(&key).is_some_and(|other| *other != filter) {
                    bail!(
                        "XDP rules give list {} on {} different connections or udp settings",
                        key.1,
                        key.0
                    )
                }
                filters.insert(key, filter);
            }
        }
        Ok(filters)
    }

    /// The lists TC drops on each egress interface.
    pub fn resolve_tc_lists(&self, zones: &Zones) -> Result<BTreeMap<String, BTreeSet<ListName>>> {
        let mut interfaces = BTreeMap::<_, BTreeSet<_>>::new();
        for rule in &self.tc.rules {
            for interface in zones.interfaces(&rule.egress_zones)? {
                interfaces
                    .entry(interface)
                    .or_default()
                    .insert(rule.list.clone());
            }
        }
        Ok(interfaces)
    }

    pub fn reconcile(&self) -> Duration {
        Duration::from_secs(self.runtime.reconcile_secs)
    }

    pub fn resolve_rules(&self, zones: &Zones) -> Result<Vec<ResolvedRule>> {
        zones.resolve(&self.rules)
    }

    pub fn load_zones(&self) -> Result<Zones> {
        match (&self.files.zones, &self.zones) {
            (Some(path), None) => Zones::load(path),
            (None, Some(zones)) => Ok(zones.clone()),
            (None, None) => bail!("zones must be defined in [zones] or [files].zones"),
            (Some(_), Some(_)) => {
                bail!("zones must be defined in only one of [zones] or [files].zones")
            }
        }
    }
}

pub fn open_list(path: &Path) -> Result<std::io::BufReader<std::fs::File>> {
    Ok(std::io::BufReader::new(
        std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const INLINE_CONFIG: &str = r#"
[lists]
inbound = "/data/inbound.txt"
outbound = "/data/outbound.txt"

[zones]
WAN = ["eth0"]
LOCAL = { interfaces = [], local = true }

[[rules.input]]
list = "inbound"
ingress_zones = ["WAN"]
"#;

    #[test]
    fn accepts_inline_zones_without_a_zones_file() {
        let config: Config = toml::from_str(INLINE_CONFIG).unwrap();
        config.validate(false).unwrap();

        let rules = config.resolve_rules(&config.load_zones().unwrap()).unwrap();
        assert_eq!(rules[0].ingress, ["eth0"]);
    }

    #[test]
    fn accepts_an_omitted_unused_list() {
        let text = INLINE_CONFIG.replace("outbound = \"/data/outbound.txt\"\n", "");
        let config: Config = toml::from_str(&text).unwrap();

        config.validate(false).unwrap();
        assert_eq!(config.used_lists().len(), 1);
    }

    #[test]
    fn rejects_an_undefined_list() {
        let text = INLINE_CONFIG.replace("inbound = \"/data/inbound.txt\"\n", "");
        let config: Config = toml::from_str(&text).unwrap();

        let error = config.validate(false).unwrap_err().to_string();
        assert!(error.contains("list inbound, which [lists] does not define"));
    }

    #[test]
    fn rejects_inline_and_file_zones_together() {
        let text = INLINE_CONFIG.replacen(
            "[lists]",
            "[files]\nzones = \"/data/zones.json\"\n[lists]",
            1,
        );
        let config: Config = toml::from_str(&text).unwrap();

        assert!(
            config
                .validate(false)
                .unwrap_err()
                .to_string()
                .contains("only one")
        );
    }

    #[test]
    fn metrics_listen_accepts_one_address_or_a_list() {
        let one: Config = toml::from_str(&format!(
            "{INLINE_CONFIG}\n[metrics]\nlisten = \"127.0.0.1:9737\"\n"
        ))
        .unwrap();
        assert_eq!(one.metrics.listen, ["127.0.0.1:9737".parse().unwrap()]);

        let many: Config = toml::from_str(&format!(
            "{INLINE_CONFIG}\n[metrics]\nlisten = [\"127.0.0.1:9737\", \"[::1]:9737\"]\n"
        ))
        .unwrap();
        many.validate(false).unwrap();
        assert_eq!(
            many.metrics.listen,
            [
                "127.0.0.1:9737".parse::<SocketAddr>().unwrap(),
                "[::1]:9737".parse().unwrap()
            ]
        );

        let duplicate: Config = toml::from_str(&format!(
            "{INLINE_CONFIG}\n[metrics]\nlisten = [\"[::1]:9737\", \"[::1]:9737\"]\n"
        ))
        .unwrap();
        assert!(duplicate.validate(false).is_err());
    }

    #[test]
    fn metrics_listen_flag_splits_on_commas() {
        let cli = Cli::try_parse_from([
            "cidrwall",
            "--metrics-listen",
            "127.0.0.1:9737,[::1]:9737",
            "--metrics-listen",
            "10.0.0.1:9737",
        ])
        .unwrap();
        assert_eq!(cli.metrics_listen.len(), 3);
    }

    #[test]
    fn explicit_zones_path_overrides_inline_zones() {
        let root = tempfile::tempdir().unwrap();
        let config_path = root.path().join("cidrwall.toml");
        let zones_path = root.path().join("zones.json");
        std::fs::write(&config_path, INLINE_CONFIG).unwrap();
        std::fs::write(&zones_path, r#"{"WAN":["wan0"]}"#).unwrap();
        let cli = Cli {
            config: config_path,
            zones: Some(zones_path),
            list: vec![parse_list("outbound=/other/outbound.txt").unwrap()],
            table: None,
            priority: None,
            debounce_ms: None,
            reconcile_secs: None,
            allow_flowtable_bypass: None,
            populate_batch_elements: None,
            metrics_listen: Vec::new(),
            status_file: None,
            check: false,
            cleanup: None,
        };

        let config = Config::load(&cli).unwrap();
        let rules = config.resolve_rules(&config.load_zones().unwrap()).unwrap();
        assert_eq!(rules[0].ingress, ["wan0"]);
        assert_eq!(
            config.lists.values().collect::<Vec<_>>(),
            [
                Path::new("/data/inbound.txt"),
                Path::new("/other/outbound.txt")
            ]
        );
    }

    #[test]
    fn accepts_xdp_ingress_with_nftables_output() {
        let text = r#"
[lists]
inbound = "/data/inbound.txt"
outbound = "/data/outbound.txt"
[zones]
WAN = ["eth0"]
[[xdp.rules]]
list = "inbound"
ingress_zones = ["WAN"]
[[rules.output]]
list = "outbound"
egress_zones = ["WAN"]
"#;
        let config: Config = toml::from_str(text).unwrap();
        config.validate(false).unwrap();
        assert_eq!(
            config
                .resolve_xdp_filters(&config.load_zones().unwrap())
                .unwrap(),
            [(("eth0".to_owned(), name("inbound")), XdpFilter::All)]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn rejects_accidental_xdp_nftables_overlap() {
        let text = INLINE_CONFIG.replace(
            "[[rules.input]]",
            "[[xdp.rules]]\nlist = \"inbound\"\ningress_zones = [\"WAN\"]\n\n[[rules.input]]",
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(
            config
                .validate(false)
                .unwrap_err()
                .to_string()
                .contains("overlap")
        );

        let allowed = text.replace("[zones]", "[xdp]\nallow_nftables_overlap = true\n\n[zones]");
        let config: Config = toml::from_str(&allowed).unwrap();
        config.validate(false).unwrap();
    }

    #[test]
    fn accepts_tc_outbound_rules_and_deduplicates_interfaces() {
        let text = r#"
[lists]
outbound = "/data/outbound.txt"
[zones]
WAN = ["eth0", "eth1"]
BACKUP = ["eth1"]
[tc]
attach_order = "last"
[[tc.rules]]
list = "outbound"
egress_zones = ["WAN", "BACKUP"]
"#;
        let config: Config = toml::from_str(text).unwrap();
        config.validate(false).unwrap();
        assert_eq!(config.tc.attach_order, TcAttachOrder::Last);
        assert_eq!(
            config
                .resolve_tc_lists(&config.load_zones().unwrap())
                .unwrap(),
            ["eth0", "eth1"]
                .map(|interface| (interface.to_owned(), [name("outbound")].into()))
                .into()
        );
    }

    #[test]
    fn rejects_empty_egress_rules() {
        let empty = r#"
[lists]
outbound = "/data/outbound.txt"
[zones]
WAN = ["eth0"]
[tc]
[[tc.rules]]
list = "outbound"
egress_zones = []
"#;
        let config: Config = toml::from_str(empty).unwrap();
        assert!(
            config
                .validate(false)
                .unwrap_err()
                .to_string()
                .contains("at least one egress zone")
        );
    }

    #[test]
    fn rejects_accidental_tc_nftables_overlap() {
        let text = r#"
[lists]
outbound = "/data/outbound.txt"
[zones]
WAN = ["eth0"]
[tc]
[[tc.rules]]
list = "outbound"
egress_zones = ["WAN"]
[[rules.output]]
list = "outbound"
egress_zones = ["WAN"]
"#;
        let config: Config = toml::from_str(text).unwrap();
        assert!(
            config
                .validate(false)
                .unwrap_err()
                .to_string()
                .contains("overlap")
        );

        let allowed = text.replace("[tc]", "[tc]\nallow_nftables_overlap = true");
        let config: Config = toml::from_str(&allowed).unwrap();
        config.validate(false).unwrap();
    }

    #[test]
    fn rejects_shared_xdp_and_tc_pin_paths() {
        let text = INLINE_CONFIG.replace(
            "[zones]",
            "[tc]\npin_path = \"/sys/fs/bpf/cidrwall\"\n\n[zones]",
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(
            config
                .validate(false)
                .unwrap_err()
                .to_string()
                .contains("must be different")
        );
    }

    const NEW_BASE: &str = r#"
[lists]
inbound = "/data/inbound.txt"
outbound = "/data/outbound.txt"
[zones]
WAN = ["eth0"]
WAN2 = ["eth2"]
BOTH = ["eth0", "eth2"]
LAN = ["eth1"]
"#;

    fn name(value: &str) -> ListName {
        value.parse().unwrap()
    }

    fn check(rules: &str) -> Result<Config> {
        let config: Config = toml::from_str(&format!("{NEW_BASE}{rules}"))?;
        config.validate(false)?;
        Ok(config)
    }

    #[track_caller]
    fn rejects(rules: &str, reason: &str) {
        let error = check(rules).unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
    }

    fn xdp_rule(zone: &str, extra: &str) -> String {
        format!("[[xdp.rules]]\nlist = \"inbound\"\ningress_zones = [\"{zone}\"]\n{extra}\n")
    }

    fn nft_rule(chain: &str, zone: &str, extra: &str) -> String {
        let egress = if chain == "forward" {
            "egress_zones = [\"LAN\"]\nmatch = \"source\""
        } else {
            ""
        };
        format!(
            "[[rules.{chain}]]\nlist = \"inbound\"\ningress_zones = [\"{zone}\"]\n{egress}\n{extra}\n"
        )
    }

    const NEW: &str = "connections = \"new\"";
    const TRACK: &str = "connections = \"new\"\nudp = \"track\"";
    const NFTABLES: &str = "connections = \"new\"\nudp = \"nftables\"";

    #[test]
    fn rules_filter_all_connections_by_default() {
        let config = check(&xdp_rule("WAN", "")).unwrap();
        let filters = config.resolve_xdp_filters(&config.load_zones().unwrap());
        assert_eq!(
            filters.unwrap()[&("eth0".to_owned(), name("inbound"))],
            XdpFilter::All
        );
        assert!(!config.tracks_flows());
        let config = check(&nft_rule("input", "WAN", "")).unwrap();
        let rules = config.resolve_rules(&config.load_zones().unwrap()).unwrap();
        assert_eq!(rules[0].connections, Connections::All);
        assert_eq!(rules[0].address, AddressField::Source);
    }

    #[test]
    fn xdp_new_connections_need_an_explicit_udp_choice() {
        rejects(&xdp_rule("WAN", NEW), "must set udp");
        rejects(&xdp_rule("WAN", "udp = \"track\""), "udp is only valid");
        let config = check(&xdp_rule("WAN", TRACK)).unwrap();
        assert!(config.tracks_flows());
        let filters = config.resolve_xdp_filters(&config.load_zones().unwrap());
        assert_eq!(
            filters.unwrap()[&("eth0".to_owned(), name("inbound"))],
            XdpFilter::NewTracked
        );
    }

    #[test]
    fn one_interface_cannot_have_two_xdp_filters() {
        let rules = xdp_rule("BOTH", TRACK) + &xdp_rule("WAN2", "");
        rejects(&rules, "different connections or udp settings");
        check(&(xdp_rule("WAN", TRACK) + &xdp_rule("WAN2", ""))).unwrap();
        check(&(xdp_rule("BOTH", TRACK) + &xdp_rule("WAN", TRACK))).unwrap();
    }

    #[test]
    fn udp_left_to_nftables_needs_a_matching_rule() {
        let xdp = xdp_rule("BOTH", NFTABLES);
        rejects(&xdp, "no nftables input or forward rule matches");
        rejects(
            &(xdp.clone() + &nft_rule("input", "WAN", NEW)),
            "on eth2 leaves UDP to nftables",
        );
        // The overlap is the point, so it needs no override, and either chain is enough.
        check(&(xdp.clone() + &nft_rule("input", "BOTH", NEW))).unwrap();
        check(&(xdp.clone() + &nft_rule("forward", "BOTH", NEW))).unwrap();
        rejects(
            &(xdp + &nft_rule("input", "BOTH", "")),
            "set connections = \"new\" on both",
        );
    }

    #[test]
    fn nftables_must_not_drop_replies_that_xdp_passes() {
        let rules = xdp_rule("WAN", TRACK) + &nft_rule("input", "WAN", "");
        let allowed = format!("[xdp]\nallow_nftables_overlap = true\n{rules}");
        rejects(&allowed, "set connections = \"new\" on both");
        let rules = xdp_rule("WAN", TRACK) + &nft_rule("input", "WAN", NEW);
        rejects(&rules, "xdp.allow_nftables_overlap = true");
        check(&format!("[xdp]\nallow_nftables_overlap = true\n{rules}")).unwrap();
    }

    #[test]
    fn new_connections_are_judged_by_their_source() {
        let reason = "connections = \"new\" needs an input or forward rule that matches the source";
        let output = "[[rules.output]]\nlist = \"outbound\"\nconnections = \"new\"\n";
        rejects(output, reason);
        rejects(&format!("{output}match = \"source\"\n"), reason);
        let forward = nft_rule("forward", "WAN", NEW);
        rejects(&forward.replace("\"source\"", "\"destination\""), reason);
        check(&forward).unwrap();
    }

    #[test]
    fn rules_choose_which_address_to_match() {
        let field = |rule: &str| {
            let config = check(rule)?;
            let rules = config.resolve_rules(&config.load_zones()?)?;
            Ok::<_, anyhow::Error>(rules[0].address)
        };
        let input = nft_rule("input", "WAN", "");
        assert_eq!(field(&input).unwrap(), AddressField::Source);
        let destination = nft_rule("input", "WAN", "match = \"destination\"");
        assert_eq!(field(&destination).unwrap(), AddressField::Destination);
        let output = "[[rules.output]]\nlist = \"inbound\"\n";
        assert_eq!(field(output).unwrap(), AddressField::Destination);
        let forward = nft_rule("forward", "WAN", "").replace("match = \"source\"", "");
        rejects(&forward, "forward rules must set match");
    }

    #[test]
    fn lists_have_usable_names() {
        for good in ["a", "drop-all_2", &"x".repeat(32)] {
            assert_eq!(name(good).as_str(), good);
        }
        for bad in ["", "2nd", "_a", "A", "a.b", "a b", "a/b", &"x".repeat(33)] {
            assert!(bad.parse::<ListName>().is_err(), "{bad}");
            let text = format!("[lists]\n\"{bad}\" = \"/x\"\n");
            assert!(toml::from_str::<Config>(&text).is_err(), "{bad}");
        }
        assert!(parse_list("a").is_err());
        assert!(parse_list("a=").is_err());
        assert!(parse_list("A=/x").is_err());
        let cli = Cli::try_parse_from(["cidrwall", "--list", "a=/x,b=/y", "--list", "c=/z=1"]);
        assert_eq!(cli.unwrap().list[2], (name("c"), "/z=1".into()));
    }

    #[test]
    fn overlap_is_judged_for_each_list() {
        let other = |rule: String| rule.replace("\"inbound\"", "\"outbound\"");
        // Dropping everything from one list and new connections from another is the point.
        let strict = other(xdp_rule("WAN", ""));
        let config = check(&(xdp_rule("WAN", TRACK) + &strict)).unwrap();
        let filters = config
            .resolve_xdp_filters(&config.load_zones().unwrap())
            .unwrap();
        assert_eq!(
            filters.into_values().collect::<Vec<_>>(),
            [XdpFilter::NewTracked, XdpFilter::All]
        );
        check(&(xdp_rule("WAN", TRACK) + &other(nft_rule("input", "WAN", "")))).unwrap();
        // Matching destinations on input is not what XDP does.
        check(&(xdp_rule("WAN", "") + &nft_rule("input", "WAN", "match = \"destination\"")))
            .unwrap();
        rejects(
            &(xdp_rule("WAN", NFTABLES) + &other(nft_rule("input", "WAN", NEW))),
            "no nftables input or forward rule matches",
        );
    }

    #[test]
    fn ebpf_backends_take_eight_lists() {
        let config = |count: usize, rule: &str, zones: &str| {
            let mut text = String::from("[zones]\nWAN = [\"eth0\"]\n[lists]\n");
            for list in 0..count {
                text += &format!("l{list} = \"/l{list}\"\n");
            }
            for list in 0..count {
                text += &format!("[[{rule}]]\nlist = \"l{list}\"\n{zones} = [\"WAN\"]\n");
            }
            toml::from_str::<Config>(&text).unwrap().validate(false)
        };
        for (rule, zones) in [("xdp.rules", "ingress_zones"), ("tc.rules", "egress_zones")] {
            config(8, rule, zones).unwrap();
            let error = config(9, rule, zones).unwrap_err().to_string();
            assert!(error.contains("the limit is 8"), "{error}");
        }
        config(20, "rules.input", "ingress_zones").unwrap();
    }

    #[test]
    fn configurations_from_before_named_lists_are_explained() {
        for old in [
            "[files]\ninbound = \"/x\"\n",
            "[files]\noutbound = \"/x\"\n",
            "[[xdp.rules]]\nblocklist = \"inbound\"\ningress_zones = []\n",
        ] {
            let error = format!("{:#}", Config::parse(old).unwrap_err());
            assert!(error.contains("predates named lists"), "{error}");
        }
        let error = format!("{:#}", Config::parse("[files]\nother = 1\n").unwrap_err());
        assert!(!error.contains("predates"), "{error}");
    }

    #[test]
    fn flow_limits_are_checked() {
        let rule = xdp_rule("WAN", TRACK);
        for (setting, reason) in [
            ("flow_max_entries = 0", "flow_max_entries must be non-zero"),
            ("flow_timeout_secs = 0", "between 1 and 86400"),
            ("flow_timeout_secs = 86401", "between 1 and 86400"),
            (
                "flow_unreplied_timeout_secs = 0",
                "flow_unreplied_timeout_secs must be between 1 and 86400",
            ),
        ] {
            rejects(&format!("[xdp]\n{setting}\n{rule}"), reason);
        }
    }
}
