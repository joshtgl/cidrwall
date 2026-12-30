//! Optional Prometheus `/metrics` listener.
//!
//! The daemon records apply outcomes into shared state; packet counters are read from the kernel
//! when a scrape arrives, so the endpoint never serves stale values and needs no timer.

use crate::{
    config::{Config, ListName},
    netlink::ListGeneration,
};
use anyhow::{Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Budget for reading a whole request, and separately for writing the whole response.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const BIND_RETRY_INITIAL: Duration = Duration::from_secs(1);
const BIND_RETRY_MAX: Duration = Duration::from_secs(60);
const ACCEPT_ERROR_DELAY: Duration = Duration::from_millis(100);
const MAX_REQUEST_BYTES: u64 = 8192;
const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Outcome of one successful eBPF apply, which loads all of a backend's lists together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyStats {
    pub ipv4_prefixes: u64,
    pub ipv6_prefixes: u64,
    pub source_cidrs: BTreeMap<ListName, u64>,
    pub slot: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Engine {
    Nftables,
    Xdp,
    Tc,
}

impl Engine {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Nftables => "nftables",
            Self::Xdp => "xdp",
            Self::Tc => "tc",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ApplyState {
    pub(crate) active_slot: Option<u32>,
    pub(crate) ipv4_entries: u64,
    pub(crate) ipv6_entries: u64,
    pub(crate) source_cidrs: BTreeMap<ListName, u64>,
    pub(crate) last_success_unix: Option<u64>,
    pub(crate) failures: u64,
    pub(crate) last_ok: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct State {
    /// nftables applies each list on its own; XDP and TC apply theirs as one, without a name.
    pub(crate) applies: BTreeMap<(Engine, Option<ListName>), ApplyState>,
    pub(crate) interfaces: BTreeMap<Engine, BTreeMap<u32, String>>,
    /// Interfaces the nftables rules match, which have no per-interface counters.
    pub(crate) nft_interfaces: BTreeMap<ListName, BTreeSet<String>>,
    pub(crate) reconcile_failures: u64,
    /// Live flows and the flow table's capacity; `None` unless a rule tracks flows.
    pub(crate) flows: Option<(u64, u64)>,
    scrape_errors: BTreeMap<Engine, u64>,
}

/// Cheap handle to the daemon's metric state; clones share the same state.
#[derive(Clone, Default)]
pub struct Metrics(Arc<Mutex<State>>);

impl Metrics {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Register a list nftables enforces, so it reports `last_apply_ok 0` before its first apply.
    pub fn configure_nftables(&self, list: &ListName, interfaces: BTreeSet<String>) {
        let mut state = self.lock();
        let apply = ApplyState {
            source_cidrs: [(list.clone(), 0)].into(),
            ..ApplyState::default()
        };
        state
            .applies
            .insert((Engine::Nftables, Some(list.clone())), apply);
        state.nft_interfaces.insert(list.clone(), interfaces);
    }

    /// Register an eBPF backend and all its lists.
    pub fn configure_ebpf(&self, engine: Engine, lists: BTreeSet<ListName>) {
        let apply = ApplyState {
            source_cidrs: lists.into_iter().map(|list| (list, 0)).collect(),
            ..ApplyState::default()
        };
        self.lock().applies.insert((engine, None), apply);
    }

    pub fn applied_nftables(&self, generation: &ListGeneration) {
        self.applied(
            (Engine::Nftables, Some(generation.list.clone())),
            ApplyState {
                ipv4_entries: generation.ipv4_intervals,
                ipv6_entries: generation.ipv6_intervals,
                source_cidrs: [(generation.list.clone(), generation.source_cidrs)].into(),
                ..ApplyState::default()
            },
        );
    }

    pub fn applied_ebpf(&self, engine: Engine, stats: ApplyStats) {
        self.applied(
            (engine, None),
            ApplyState {
                active_slot: Some(stats.slot),
                ipv4_entries: stats.ipv4_prefixes,
                ipv6_entries: stats.ipv6_prefixes,
                source_cidrs: stats.source_cidrs,
                ..ApplyState::default()
            },
        );
    }

    fn applied(&self, key: (Engine, Option<ListName>), apply: ApplyState) {
        let mut state = self.lock();
        let entry = state.applies.entry(key).or_default();
        *entry = ApplyState {
            last_success_unix: Some(unix_now()),
            last_ok: true,
            failures: entry.failures,
            ..apply
        };
    }

    pub fn apply_failed(&self, engine: Engine, list: Option<&ListName>) {
        let mut state = self.lock();
        let entry = state.applies.entry((engine, list.cloned())).or_default();
        entry.failures += 1;
        entry.last_ok = false;
    }

    pub fn reconcile_failed(&self) {
        self.lock().reconcile_failures += 1;
    }

    pub fn set_flows(&self, live: u64, capacity: u64) {
        self.lock().flows = Some((live, capacity));
    }

    pub fn set_interfaces(&self, engine: Engine, interfaces: BTreeMap<u32, String>) {
        self.lock().interfaces.insert(engine, interfaces);
    }
}

/// Packets an eBPF program saw on one interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PacketSample {
    pub(crate) engine: Engine,
    pub(crate) interface: String,
    pub(crate) family: &'static str,
    pub(crate) verdict: &'static str,
    pub(crate) packets: u64,
    pub(crate) bytes: u64,
}

/// Packets dropped because of one list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListSample {
    pub(crate) engine: Engine,
    pub(crate) list: ListName,
    pub(crate) family: &'static str,
    pub(crate) packets: u64,
    pub(crate) bytes: u64,
}

/// The daemon's recorded state with the kernel counters read alongside it.
pub(crate) struct Sample {
    pub(crate) state: State,
    pub(crate) packets: Vec<PacketSample>,
    pub(crate) lists: Vec<ListSample>,
    /// XDP flow-tracking events by name; empty unless a rule tracks flows.
    pub(crate) flow_events: Vec<(&'static str, u64)>,
    /// Engines whose counters could not be read this time.
    pub(crate) failed: Vec<Engine>,
}

/// Bind the listener and serve scrapes on a background thread.
/// Start one listener thread per address. Binding happens on that thread and is retried with
/// backoff, so an address that is not yet available never blocks or fails blocklist enforcement.
pub fn spawn(addresses: &[SocketAddr], config: &Config, metrics: &Metrics) -> Result<()> {
    for &address in addresses {
        let config = config.clone();
        let metrics = metrics.clone();
        thread::Builder::new()
            .name("metrics".into())
            .spawn(move || listen(address, &config, &metrics, BIND_RETRY_INITIAL))
            .with_context(|| format!("spawn metrics listener thread for {address}"))?;
    }
    Ok(())
}

fn listen(address: SocketAddr, config: &Config, metrics: &Metrics, retry: Duration) {
    let listener = bind_with_retry(address, retry);
    log::info!("metrics listener started: address={address} path=/metrics");
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if let Err(error) = serve(stream, config, metrics) {
                    log::debug!("metrics request failed: address={address}: {error}");
                }
            }
            Err(error) => {
                log::warn!("metrics listener accept failed: address={address}: {error}");
                // Errors such as EMFILE persist briefly; avoid spinning on them.
                thread::sleep(ACCEPT_ERROR_DELAY);
            }
        }
    }
}

/// Bind `address`, doubling the delay between attempts up to `BIND_RETRY_MAX`. A failure is
/// logged as a warning when first seen or when the error changes; repeats are logged at debug.
fn bind_with_retry(address: SocketAddr, initial: Duration) -> TcpListener {
    let mut delay = initial;
    let mut last_error = None;
    loop {
        match TcpListener::bind(address) {
            Ok(listener) => return listener,
            Err(error) => {
                let message = error.to_string();
                if last_error.as_ref() == Some(&message) {
                    log::debug!(
                        "metrics listener bind failed: address={address} retry_in={delay:?}: {error}"
                    );
                } else {
                    log::warn!(
                        "metrics listener bind failed; retrying in the background: address={address} retry_in={delay:?}: {error}"
                    );
                    last_error = Some(message);
                }
                thread::sleep(delay);
                delay = delay.saturating_mul(2).min(BIND_RETRY_MAX);
            }
        }
    }
}

/// Socket I/O bounded by one deadline across every call, so a client trickling bytes cannot hold
/// a listener thread longer than the deadline.
struct Deadline<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl<'a> Deadline<'a> {
    fn new(stream: &'a TcpStream, budget: Duration) -> Self {
        Self {
            stream,
            deadline: Instant::now() + budget,
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "metrics request deadline exceeded",
            ));
        }
        Ok(remaining)
    }
}

impl Read for Deadline<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        let mut stream = self.stream;
        stream.read(buffer)
    }
}

impl Write for Deadline<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        let mut stream = self.stream;
        stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut stream = self.stream;
        stream.flush()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Route {
    Metrics,
    NotFound,
    MethodNotAllowed,
    BadRequest,
}

fn route(request_line: &str) -> Route {
    let mut parts = request_line.split_ascii_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Route::BadRequest;
    };
    if !version.starts_with("HTTP/") {
        return Route::BadRequest;
    }
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    match (method, path) {
        ("GET", "/metrics") => Route::Metrics,
        (_, "/metrics") => Route::MethodNotAllowed,
        _ => Route::NotFound,
    }
}

fn serve(stream: TcpStream, config: &Config, metrics: &Metrics) -> io::Result<()> {
    let mut reader =
        BufReader::new(Deadline::new(&stream, REQUEST_TIMEOUT).take(MAX_REQUEST_BYTES));
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    // Drain headers so closing the socket does not reset the connection before the reply lands.
    let mut header = String::new();
    while reader.read_line(&mut header)? > 0 && !matches!(header.as_str(), "\r\n" | "\n") {
        header.clear();
    }
    let (status, content_type, body) = match route(&request_line) {
        Route::Metrics => ("200 OK", CONTENT_TYPE, collect(config, metrics)),
        Route::NotFound => ("404 Not Found", "text/plain", "not found\n".into()),
        Route::MethodNotAllowed => (
            "405 Method Not Allowed",
            "text/plain",
            "method not allowed\n".into(),
        ),
        Route::BadRequest => ("400 Bad Request", "text/plain", "bad request\n".into()),
    };
    let mut stream = Deadline::new(&stream, REQUEST_TIMEOUT);
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

/// Read kernel counters, then render them with the daemon's recorded state.
fn collect(config: &Config, metrics: &Metrics) -> String {
    let sample = sample(config, metrics);
    render(&sample)
}

/// Read kernel counters and take a copy of the daemon's recorded state.
pub(crate) fn sample(config: &Config, metrics: &Metrics) -> Sample {
    let mut sample = Sample {
        state: metrics.lock().clone(),
        packets: Vec::new(),
        lists: Vec::new(),
        flow_events: Vec::new(),
        failed: Vec::new(),
    };
    #[cfg(feature = "xdp")]
    if !config.xdp.rules.is_empty() {
        let mut result = ebpf_samples(&mut sample, Engine::Xdp, &config.xdp.pin_path);
        if config.tracks_flows() {
            result = result.and_then(|()| {
                let events = crate::xdp::read_flow_events(&config.xdp.pin_path)?;
                sample
                    .flow_events
                    .extend(events.iter().map(|(event, total)| (event.name(), *total)));
                Ok(())
            });
        }
        if let Err(error) = result {
            log::debug!("XDP counters unavailable: {error:#}");
            sample.failed.push(Engine::Xdp);
        }
    }
    #[cfg(feature = "tc")]
    if !config.tc.rules.is_empty()
        && let Err(error) = ebpf_samples(&mut sample, Engine::Tc, &config.tc.pin_path)
    {
        log::debug!("TC counters unavailable: {error:#}");
        sample.failed.push(Engine::Tc);
    }
    if !config.nftables_lists().is_empty() {
        match crate::netlink::drop_counters(config) {
            Ok(values) => sample
                .lists
                .extend(values.into_iter().map(|value| ListSample {
                    engine: Engine::Nftables,
                    list: value.list,
                    family: value.family,
                    packets: value.packets,
                    bytes: value.bytes,
                })),
            Err(error) => {
                log::debug!("nftables counters unavailable: {error}");
                sample.failed.push(Engine::Nftables);
            }
        }
    }
    let mut state = metrics.lock();
    for engine in &sample.failed {
        *state.scrape_errors.entry(*engine).or_default() += 1;
    }
    sample.state = state.clone();
    drop(state);
    sample
}

/// Add one eBPF backend's counters to the sample.
#[cfg(any(feature = "xdp", feature = "tc"))]
fn ebpf_samples(sample: &mut Sample, engine: Engine, pin_path: &std::path::Path) -> Result<()> {
    use cidrwall_common::{Family, counter_index};
    let names = sample.state.interfaces.get(&engine);
    for (ifindex, counters) in crate::counters::read_pinned(pin_path)? {
        let interface = match ifindex {
            None => String::new(),
            Some(ifindex) => names
                .and_then(|names| names.get(&ifindex))
                .cloned()
                .unwrap_or_else(|| ifindex.to_string()),
        };
        for family in Family::ALL {
            for (verdict, dropped) in [("pass", false), ("drop", true)] {
                let Some(&counter) = counters.slots.get(counter_index(family, dropped)) else {
                    continue;
                };
                sample.packets.push(PacketSample {
                    engine,
                    interface: interface.clone(),
                    family: family.name(),
                    verdict,
                    packets: counter.packets,
                    bytes: counter.bytes,
                });
            }
        }
    }
    // Before this daemon's first load, the per-list counts may belong to other lists.
    let Some(apply) = sample
        .state
        .applies
        .get(&(engine, None))
        .filter(|apply| apply.last_success_unix.is_some())
    else {
        return Ok(());
    };
    // Sorted, so positions match the lists' bits.
    let lists = apply.source_cidrs.keys();
    let drops = crate::counters::read_list_drops(pin_path, lists.len())?;
    for (list, counters) in lists.zip(drops) {
        for family in [Family::Ipv4, Family::Ipv6] {
            let Some(&counter) = counters.slots.get(counter_index(family, true)) else {
                continue;
            };
            sample.lists.push(ListSample {
                engine,
                list: list.clone(),
                family: family.name(),
                packets: counter.packets,
                bytes: counter.bytes,
            });
        }
    }
    Ok(())
}

fn render(sample: &Sample) -> String {
    let state = &sample.state;
    let mut out = String::new();
    let packet_labels = |sample: &PacketSample| {
        format!(
            "backend=\"{}\",interface=\"{}\",family=\"{}\",verdict=\"{}\"",
            sample.engine.name(),
            escape(&sample.interface),
            sample.family,
            sample.verdict
        )
    };
    let list_labels = |sample: &ListSample| {
        format!(
            "backend=\"{}\",list=\"{}\",family=\"{}\"",
            sample.engine.name(),
            sample.list,
            sample.family
        )
    };
    let mut family = |name: &str, kind: &str, help: &str, lines: Vec<(String, u64)>| {
        header(&mut out, name, kind, help);
        for (labels, value) in lines {
            sample_line(&mut out, name, &labels, value);
        }
    };
    let packets = |value: fn(&PacketSample) -> u64| {
        let lines = sample.packets.iter();
        lines
            .map(|line| (packet_labels(line), value(line)))
            .collect()
    };
    let lists = |value: fn(&ListSample) -> u64| {
        let lines = sample.lists.iter();
        lines.map(|line| (list_labels(line), value(line))).collect()
    };
    family(
        "cidrwall_packets_total",
        "counter",
        "Packets XDP and TC evaluated on an interface.",
        packets(|line| line.packets),
    );
    family(
        "cidrwall_bytes_total",
        "counter",
        "Bytes XDP and TC evaluated on an interface.",
        packets(|line| line.bytes),
    );
    family(
        "cidrwall_list_dropped_packets_total",
        "counter",
        "Packets dropped because of a list. XDP and TC count from the daemon's start.",
        lists(|line| line.packets),
    );
    family(
        "cidrwall_list_dropped_bytes_total",
        "counter",
        "Bytes dropped because of a list. XDP and TC count from the daemon's start.",
        lists(|line| line.bytes),
    );
    if !sample.flow_events.is_empty() {
        let events = sample.flow_events.iter();
        family(
            "cidrwall_xdp_flow_events_total",
            "counter",
            "Flow tracking for XDP rules with udp = \"track\"; unmatched packets were dropped.",
            events
                .map(|(event, total)| (format!("event=\"{event}\""), *total))
                .collect(),
        );
    }
    if let Some((live, capacity)) = state.flows {
        family(
            "cidrwall_xdp_flows",
            "gauge",
            "Tracked flows that had not expired at the last reconciliation.",
            vec![(String::new(), live)],
        );
        family(
            "cidrwall_xdp_flow_capacity",
            "gauge",
            "Flows the table holds before it evicts the least recently used.",
            vec![(String::new(), capacity)],
        );
    }

    let applies = |value: &dyn Fn(&ApplyState) -> Option<u64>| -> Vec<_> {
        state
            .applies
            .iter()
            .filter_map(|((engine, list), apply)| {
                Some((apply_labels(*engine, list.as_ref()), value(apply)?))
            })
            .collect()
    };
    family(
        "cidrwall_loaded_entries",
        "gauge",
        "Active kernel entries: nftables interval elements by list, or eBPF prefixes for all lists together.",
        state
            .applies
            .iter()
            .flat_map(|((engine, list), apply)| {
                let labels = apply_labels(*engine, list.as_ref());
                [("ipv4", apply.ipv4_entries), ("ipv6", apply.ipv6_entries)]
                    .map(|(family, value)| (format!("{labels},family=\"{family}\""), value))
            })
            .collect(),
    );
    family(
        "cidrwall_source_cidrs",
        "gauge",
        "CIDRs read from a list's file for the active generation.",
        state
            .applies
            .iter()
            .flat_map(|((engine, _), apply)| {
                let lists = apply.source_cidrs.iter();
                lists.map(|(list, count)| (apply_labels(*engine, Some(list)), *count))
            })
            .collect(),
    );
    family(
        "cidrwall_active_slot",
        "gauge",
        "Active A/B map slot of an eBPF backend.",
        applies(&|apply| apply.active_slot.map(u64::from)),
    );
    family(
        "cidrwall_last_apply_success_timestamp_seconds",
        "gauge",
        "Unix time of the last successful apply.",
        applies(&|apply| apply.last_success_unix),
    );
    family(
        "cidrwall_last_apply_ok",
        "gauge",
        "Whether the most recent apply succeeded.",
        applies(&|apply| Some(u64::from(apply.last_ok))),
    );
    family(
        "cidrwall_apply_failures_total",
        "counter",
        "Applies rejected while the previous generation stayed active.",
        applies(&|apply| Some(apply.failures)),
    );
    family(
        "cidrwall_reconcile_failures_total",
        "counter",
        "Periodic reconciliations that reported an error.",
        vec![(String::new(), state.reconcile_failures)],
    );
    family(
        "cidrwall_scrape_errors_total",
        "counter",
        "Scrapes that could not read a backend's kernel counters.",
        state
            .scrape_errors
            .iter()
            .map(|(engine, errors)| (format!("source=\"{}\"", engine.name()), *errors))
            .collect(),
    );
    family(
        "cidrwall_build_info",
        "gauge",
        "cidrwall build information.",
        vec![(format!("version=\"{}\"", env!("CARGO_PKG_VERSION")), 1)],
    );
    out
}

/// List names need no escaping: they hold only letters, digits, `_` and `-`.
fn apply_labels(engine: Engine, list: Option<&ListName>) -> String {
    let backend = format!("backend=\"{}\"", engine.name());
    match list {
        Some(list) => format!("{backend},list=\"{list}\""),
        None => backend,
    }
}

fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

fn sample_line(out: &mut String, name: &str, labels: &str, value: impl std::fmt::Display) {
    if labels.is_empty() {
        let _ = writeln!(out, "{name} {value}");
    } else {
        let _ = writeln!(out, "{name}{{{labels}}} {value}");
    }
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// A copy of the recorded state, without reading counters.
#[cfg(test)]
pub(crate) fn state(metrics: &Metrics) -> State {
    metrics.lock().clone()
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn test_config() -> Config {
        toml::from_str(
            r#"
[zones]
WAN = ["eth0"]
[[rules.input]]
list = "inbound"
ingress_zones = ["WAN"]
"#,
        )
        .unwrap()
    }

    fn get(address: SocketAddr, path: &str) -> io::Result<String> {
        let mut stream = TcpStream::connect(address)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        write!(stream, "GET {path} HTTP/1.1\r\nHost: test\r\n\r\n")?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        Ok(response)
    }

    #[test]
    fn listener_binds_once_the_address_is_released() {
        let blocker = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = blocker.local_addr().unwrap();
        let config = test_config();
        let metrics = Metrics::default();
        thread::spawn(move || listen(address, &config, &metrics, Duration::from_millis(20)));

        // The listener keeps retrying while the port is taken; the blocker answers nothing.
        thread::sleep(Duration::from_millis(100));
        drop(blocker);

        let deadline = Instant::now() + Duration::from_secs(5);
        let response = loop {
            match get(address, "/missing") {
                Ok(response) => break response,
                Err(error) if Instant::now() < deadline => {
                    let _ = error;
                    thread::sleep(Duration::from_millis(20));
                }
                Err(error) => panic!("listener never bound {address}: {error}"),
            }
        };
        assert!(response.starts_with("HTTP/1.1 404 "), "{response}");
    }

    #[test]
    fn deadline_bounds_a_trickling_request() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let client = thread::spawn(move || {
            let mut stream = TcpStream::connect(address).unwrap();
            for _ in 0..50 {
                if stream.write_all(b"G").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let (stream, _) = listener.accept().unwrap();
        let started = Instant::now();
        let mut reader = BufReader::new(Deadline::new(&stream, Duration::from_millis(200)));
        let error = reader.read_line(&mut String::new()).unwrap_err();
        // A socket timeout surfaces as WouldBlock; an expired deadline before a read as TimedOut.
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{error}"
        );
        assert!(started.elapsed() < Duration::from_millis(600));
        drop(stream);
        client.join().unwrap();
    }

    #[test]
    fn routes_only_get_metrics() {
        assert_eq!(route("GET /metrics HTTP/1.1\r\n"), Route::Metrics);
        assert_eq!(route("GET /metrics?x=1 HTTP/1.0\r\n"), Route::Metrics);
        assert_eq!(route("POST /metrics HTTP/1.1\r\n"), Route::MethodNotAllowed);
        assert_eq!(route("GET / HTTP/1.1\r\n"), Route::NotFound);
        assert_eq!(route("GET /metrics\r\n"), Route::BadRequest);
        assert_eq!(route("GET /metrics FTP/1.1\r\n"), Route::BadRequest);
        assert_eq!(route(""), Route::BadRequest);
        assert_eq!(route("\u{0}\u{1}garbage"), Route::BadRequest);
    }

    #[test]
    fn escapes_label_values() {
        assert_eq!(escape(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(escape("a\nb"), r"a\nb");
    }

    #[test]
    fn renders_state_and_samples() {
        let metrics = Metrics::default();
        let list = |name: &str| name.parse::<ListName>().unwrap();
        metrics.configure_nftables(&list("blocked"), BTreeSet::new());
        metrics.configure_ebpf(Engine::Xdp, [list("blocked"), list("scanners")].into());
        metrics.applied_ebpf(
            Engine::Xdp,
            ApplyStats {
                ipv4_prefixes: 10,
                ipv6_prefixes: 2,
                source_cidrs: [(list("blocked"), 9), (list("scanners"), 4)].into(),
                slot: 1,
            },
        );
        metrics.apply_failed(Engine::Xdp, None);
        metrics.reconcile_failed();
        let mut state = metrics.lock().clone();
        state
            .applies
            .get_mut(&(Engine::Xdp, None))
            .unwrap()
            .last_success_unix = Some(1_700_000_000);
        state.scrape_errors.insert(Engine::Tc, 3);
        state.flows = Some((12, 65_536));
        let text = render(&Sample {
            state,
            packets: vec![PacketSample {
                engine: Engine::Xdp,
                interface: "eth0".into(),
                family: "ipv4",
                verdict: "drop",
                packets: 5,
                bytes: 300,
            }],
            lists: vec![ListSample {
                engine: Engine::Xdp,
                list: list("scanners"),
                family: "ipv4",
                packets: 4,
                bytes: 240,
            }],
            flow_events: vec![("created", 3), ("unmatched", 7)],
            failed: Vec::new(),
        });
        let lines: Vec<_> = text.lines().filter(|line| !line.starts_with('#')).collect();
        assert_eq!(
            lines,
            [
                r#"cidrwall_packets_total{backend="xdp",interface="eth0",family="ipv4",verdict="drop"} 5"#,
                r#"cidrwall_bytes_total{backend="xdp",interface="eth0",family="ipv4",verdict="drop"} 300"#,
                r#"cidrwall_list_dropped_packets_total{backend="xdp",list="scanners",family="ipv4"} 4"#,
                r#"cidrwall_list_dropped_bytes_total{backend="xdp",list="scanners",family="ipv4"} 240"#,
                r#"cidrwall_xdp_flow_events_total{event="created"} 3"#,
                r#"cidrwall_xdp_flow_events_total{event="unmatched"} 7"#,
                "cidrwall_xdp_flows 12",
                "cidrwall_xdp_flow_capacity 65536",
                r#"cidrwall_loaded_entries{backend="nftables",list="blocked",family="ipv4"} 0"#,
                r#"cidrwall_loaded_entries{backend="nftables",list="blocked",family="ipv6"} 0"#,
                r#"cidrwall_loaded_entries{backend="xdp",family="ipv4"} 10"#,
                r#"cidrwall_loaded_entries{backend="xdp",family="ipv6"} 2"#,
                r#"cidrwall_source_cidrs{backend="nftables",list="blocked"} 0"#,
                r#"cidrwall_source_cidrs{backend="xdp",list="blocked"} 9"#,
                r#"cidrwall_source_cidrs{backend="xdp",list="scanners"} 4"#,
                r#"cidrwall_active_slot{backend="xdp"} 1"#,
                r#"cidrwall_last_apply_success_timestamp_seconds{backend="xdp"} 1700000000"#,
                r#"cidrwall_last_apply_ok{backend="nftables",list="blocked"} 0"#,
                r#"cidrwall_last_apply_ok{backend="xdp"} 0"#,
                r#"cidrwall_apply_failures_total{backend="nftables",list="blocked"} 0"#,
                r#"cidrwall_apply_failures_total{backend="xdp"} 1"#,
                "cidrwall_reconcile_failures_total 1",
                r#"cidrwall_scrape_errors_total{source="tc"} 3"#,
                &format!(
                    r#"cidrwall_build_info{{version="{}"}} 1"#,
                    env!("CARGO_PKG_VERSION")
                ),
            ]
        );
        assert!(text.contains("# TYPE cidrwall_packets_total counter\n"));
    }
}
