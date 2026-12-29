//! Optional JSON status file.
//!
//! The same state as `/metrics`, for local readers such as health checks and status tools that
//! would rather not parse Prometheus text, and without a listener. A background thread rewrites
//! it atomically every `status.interval_secs`, so a reader can tell a stuck daemon by `updated`.

use crate::{
    config::Config,
    metrics::{ApplyState, Engine, Metrics, Sample, sample, unix_now},
};
use anyhow::{Context, Result};
use serde::Serialize;
use std::{collections::BTreeSet, fs, path::Path, thread, time::Duration};

/// Bumped when a field changes meaning or goes away; new fields keep the version.
const VERSION: u32 = 2;

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Status {
    version: u32,
    /// Unix seconds of this snapshot.
    updated: u64,
    /// One entry per backend.
    enforcement: Vec<Enforcement>,
    reconcile_failures: u64,
    /// Backends whose packet counters could not be read for this snapshot.
    counter_errors: Vec<&'static str>,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Enforcement {
    backend: &'static str,
    interfaces: BTreeSet<String>,
    ipv4_prefixes: u64,
    ipv6_prefixes: u64,
    /// Active A/B map slot (XDP and TC only).
    active_slot: Option<u32>,
    /// Unix seconds since when every list has been current: the oldest of their last applies.
    last_success: Option<u64>,
    /// The most recent apply of every list succeeded; false before the first one.
    last_apply_ok: bool,
    /// Rejected reloads; the previous generation stayed active.
    apply_failures: u64,
    dropped: Counter,
    /// nftables counts drops only.
    passed: Option<Counter>,
    lists: Vec<List>,
}

/// XDP and TC apply their lists together, so there each list repeats the backend's outcome.
#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct List {
    name: String,
    source_cidrs: u64,
    last_success: Option<u64>,
    last_apply_ok: bool,
    dropped: Counter,
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
struct Counter {
    packets: u64,
    bytes: u64,
}

impl Counter {
    fn sum(values: impl Iterator<Item = (u64, u64)>) -> Self {
        values.fold(Self::default(), |total, (packets, bytes)| Self {
            packets: total.packets.saturating_add(packets),
            bytes: total.bytes.saturating_add(bytes),
        })
    }
}

/// Start the writer thread when `status.file` is set.
pub fn spawn(config: &Config, metrics: &Metrics) -> Result<()> {
    let Some(path) = config.status.file.clone() else {
        return Ok(());
    };
    let interval = Duration::from_secs(config.status.interval_secs);
    let config = config.clone();
    let metrics = metrics.clone();
    thread::Builder::new()
        .name("status".into())
        .spawn(move || {
            log::info!("status file enabled: path={}", path.display());
            let mut last_error = None;
            loop {
                let status = build(&sample(&config, &metrics), unix_now());
                match write(&path, &status) {
                    Ok(()) => last_error = None,
                    Err(error) => {
                        let message = format!("{error:#}");
                        if last_error.as_ref() != Some(&message) {
                            log::warn!("status file write failed: {message}");
                            last_error = Some(message);
                        }
                    }
                }
                thread::sleep(interval);
            }
        })
        .context("spawn status file thread")?;
    Ok(())
}

fn build(sample: &Sample, now: u64) -> Status {
    let state = &sample.state;
    let engines: BTreeSet<_> = state.applies.keys().map(|(engine, _)| *engine).collect();
    let enforcement = engines
        .into_iter()
        .map(|engine| {
            let applies: Vec<_> = state
                .applies
                .iter()
                .filter(|((applied, _), _)| *applied == engine)
                .map(|(_, apply)| apply)
                .collect();
            enforcement(sample, engine, &applies)
        })
        .collect();
    Status {
        version: VERSION,
        updated: now,
        enforcement,
        reconcile_failures: state.reconcile_failures,
        counter_errors: sample.failed.iter().map(|e| e.name()).collect(),
    }
}

fn enforcement(sample: &Sample, engine: Engine, applies: &[&ApplyState]) -> Enforcement {
    let state = &sample.state;
    let packets = |verdict: &str| {
        let packets = sample.packets.iter();
        Counter::sum(
            packets
                .filter(|p| p.engine == engine && p.verdict == verdict)
                .map(|p| (p.packets, p.bytes)),
        )
    };
    let list_drops = |name: Option<&str>| {
        let lists = sample.lists.iter();
        Counter::sum(
            lists
                .filter(|l| l.engine == engine && name.is_none_or(|name| l.list.as_str() == name))
                .map(|l| (l.packets, l.bytes)),
        )
    };
    let nftables = engine == Engine::Nftables;
    Enforcement {
        backend: engine.name(),
        interfaces: if nftables {
            state.nft_interfaces.values().flatten().cloned().collect()
        } else {
            let names = state.interfaces.get(&engine);
            names
                .into_iter()
                .flat_map(|n| n.values().cloned())
                .collect()
        },
        ipv4_prefixes: applies.iter().map(|apply| apply.ipv4_entries).sum(),
        ipv6_prefixes: applies.iter().map(|apply| apply.ipv6_entries).sum(),
        active_slot: applies.iter().find_map(|apply| apply.active_slot),
        // `None` sorts first, so one list that never loaded shows here.
        last_success: applies
            .iter()
            .map(|apply| apply.last_success_unix)
            .min()
            .flatten(),
        last_apply_ok: applies.iter().all(|apply| apply.last_ok),
        apply_failures: applies.iter().map(|apply| apply.failures).sum(),
        dropped: if nftables {
            list_drops(None)
        } else {
            packets("drop")
        },
        passed: (!nftables).then(|| packets("pass")),
        lists: applies
            .iter()
            .flat_map(|apply| {
                apply.source_cidrs.iter().map(|(list, cidrs)| List {
                    name: list.to_string(),
                    source_cidrs: *cidrs,
                    last_success: apply.last_success_unix,
                    last_apply_ok: apply.last_ok,
                    dropped: list_drops(Some(list.as_str())),
                })
            })
            .collect(),
    }
}

/// Write through a temporary file in the same directory, so readers never see a partial file.
fn write(path: &Path, status: &Status) -> Result<()> {
    let json = serde_json::to_vec_pretty(status).context("serialize status")?;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    fs::write(&temporary, json).with_context(|| format!("write {}", path.display()))?;
    fs::rename(&temporary, path).with_context(|| format!("replace {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ListName;
    use crate::metrics::{ApplyStats, ListSample, PacketSample};
    use std::collections::BTreeMap;

    /// Interface names by index, as the eBPF managers record them.
    fn names(pairs: &[(u32, &str)]) -> BTreeMap<u32, String> {
        pairs.iter().map(|(i, n)| (*i, (*n).to_string())).collect()
    }

    fn list(name: &str) -> ListName {
        name.parse().unwrap()
    }

    fn packet(interface: &str, verdict: &'static str, n: u64) -> PacketSample {
        PacketSample {
            engine: Engine::Xdp,
            interface: interface.into(),
            family: "ipv4",
            verdict,
            packets: n,
            bytes: n * 100,
        }
    }

    fn drops(engine: Engine, name: &str, n: u64) -> ListSample {
        ListSample {
            engine,
            list: list(name),
            family: "ipv4",
            packets: n,
            bytes: n * 100,
        }
    }

    #[test]
    fn summarizes_each_backend_and_its_lists() {
        let metrics = Metrics::default();
        metrics.configure_ebpf(Engine::Xdp, [list("a"), list("b")].into());
        metrics.set_interfaces(Engine::Xdp, names(&[(2, "wan0"), (3, "wan1")]));
        metrics.applied_ebpf(
            Engine::Xdp,
            ApplyStats {
                ipv4_prefixes: 10,
                ipv6_prefixes: 2,
                source_cidrs: [(list("a"), 11), (list("b"), 4)].into(),
                slot: 1,
            },
        );
        metrics.configure_nftables(&list("a"), ["wan0".to_string()].into());
        metrics.configure_nftables(&list("c"), ["lan0".to_string()].into());
        metrics.applied_nftables(&crate::netlink::ListGeneration {
            list: list("a"),
            ipv4_set: String::new(),
            ipv6_set: String::new(),
            ipv4_intervals: 7,
            ipv6_intervals: 0,
            ipv4_boundaries: 14,
            ipv6_boundaries: 0,
            source_cidrs: 8,
        });
        metrics.apply_failed(Engine::Nftables, Some(&list("c")));
        metrics.reconcile_failed();
        let sample = Sample {
            flow_events: Vec::new(),
            state: crate::metrics::state(&metrics),
            packets: vec![
                packet("wan0", "drop", 5),
                packet("wan1", "drop", 2),
                packet("wan0", "pass", 40),
            ],
            lists: vec![
                drops(Engine::Xdp, "a", 6),
                drops(Engine::Xdp, "b", 1),
                drops(Engine::Nftables, "a", 3),
                drops(Engine::Nftables, "c", 1),
            ],
            failed: vec![Engine::Tc],
        };

        let status = build(&sample, 1_000);
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["version"], 2);
        assert_eq!(json["updated"], 1_000);
        assert_eq!(json["reconcileFailures"], 1);
        assert_eq!(json["counterErrors"], serde_json::json!(["tc"]));
        let nft = &json["enforcement"][0];
        assert_eq!(nft["backend"], "nftables");
        assert_eq!(nft["interfaces"], serde_json::json!(["lan0", "wan0"]));
        assert_eq!(nft["ipv4Prefixes"], 7);
        assert_eq!(nft["lastApplyOk"], false);
        assert_eq!(nft["lastSuccess"], serde_json::Value::Null);
        assert_eq!(nft["applyFailures"], 1);
        assert_eq!(
            nft["dropped"],
            serde_json::json!({"packets": 4, "bytes": 400})
        );
        // The list that failed is named, though the other one is fine.
        let oks: Vec<_> = nft["lists"]
            .as_array()
            .unwrap()
            .iter()
            .map(|list| (list["name"].as_str(), list["lastApplyOk"].as_bool()))
            .collect();
        assert_eq!(oks, [(Some("a"), Some(true)), (Some("c"), Some(false))]);
        assert_eq!(nft["passed"], serde_json::Value::Null);
        let xdp = &json["enforcement"][1];
        assert_eq!(xdp["backend"], "xdp");
        assert_eq!(xdp["interfaces"], serde_json::json!(["wan0", "wan1"]));
        assert_eq!(xdp["ipv4Prefixes"], 10);
        assert_eq!(xdp["ipv6Prefixes"], 2);
        assert_eq!(xdp["lists"][0]["sourceCidrs"], 11);
        assert_eq!(xdp["lists"][1]["sourceCidrs"], 4);
        assert_eq!(
            xdp["lists"][1]["dropped"],
            serde_json::json!({"packets": 1, "bytes": 100})
        );
        assert_eq!(xdp["activeSlot"], 1);
        assert_eq!(xdp["lastApplyOk"], true);
        assert_eq!(
            xdp["dropped"],
            serde_json::json!({"packets": 7, "bytes": 700})
        );
        assert_eq!(
            xdp["passed"],
            serde_json::json!({"packets": 40, "bytes": 4000})
        );
    }

    #[test]
    fn replaces_the_file_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let sample = Sample {
            flow_events: Vec::new(),
            state: crate::metrics::state(&Metrics::default()),
            packets: Vec::new(),
            lists: Vec::new(),
            failed: Vec::new(),
        };
        write(&path, &build(&sample, 1)).unwrap();
        write(&path, &build(&sample, 2)).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(json["updated"], 2);
        assert_eq!(json["enforcement"], serde_json::json!([]));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
