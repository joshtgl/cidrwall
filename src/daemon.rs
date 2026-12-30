#[cfg(feature = "tc")]
use crate::tc::TcManager;
use crate::{
    blocklist,
    config::{Config, ListName, open_list},
    metrics::{self, Engine, Metrics},
    netlink::{
        ActiveGenerations, Backend, BackendError, Health, LayoutStatus, ListGeneration, apply_stats,
    },
    rules::{RenderedRule, render},
    status,
};
#[cfg(feature = "xdp")]
use crate::{config::XdpFilter, xdp::XdpManager};
use anyhow::{Context, Result, bail};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

pub struct Daemon<B> {
    config: Config,
    rules: Vec<RenderedRule>,
    protected: BTreeSet<String>,
    active: Option<ActiveGenerations>,
    backend: B,
    metrics: Metrics,
    nft_started: bool,
    #[cfg(feature = "xdp")]
    xdp: Option<XdpManager>,
    #[cfg(feature = "xdp")]
    xdp_started: bool,
    /// Interfaces whose outgoing flows XDP tracks.
    #[cfg(feature = "xdp")]
    xdp_tracked: BTreeSet<String>,
    #[cfg(feature = "tc")]
    tc: Option<TcManager>,
    #[cfg(feature = "tc")]
    tc_started: bool,
    #[cfg(feature = "tc")]
    tc_protected: BTreeSet<String>,
}

impl<B: Backend> Daemon<B> {
    pub fn new(config: Config, mut backend: B) -> Result<Self> {
        let zones = config.load_zones()?;
        let rules = render(&config.resolve_rules(&zones)?);
        let protected = rules
            .iter()
            .flat_map(|rule| rule.ingress.iter().chain(rule.egress.iter()))
            .cloned()
            .collect();
        if !rules.is_empty() {
            check_flowtables(&config, &mut backend, &protected)?;
        }
        #[cfg(feature = "tc")]
        let tc_lists = config.resolve_tc_lists(&zones)?;
        #[cfg(feature = "tc")]
        let tc_protected: BTreeSet<_> = tc_lists.keys().cloned().collect();
        #[cfg(feature = "tc")]
        if !tc_protected.is_empty() {
            check_tc_flowtables(&config, &mut backend, &tc_protected)?;
        }
        #[cfg(feature = "xdp")]
        let xdp_filters = config.resolve_xdp_filters(&zones)?;
        #[cfg(feature = "xdp")]
        let xdp_tracked: BTreeSet<_> = xdp_filters
            .iter()
            .filter(|(_, filter)| **filter == XdpFilter::NewTracked)
            .map(|((interface, _), _)| interface.clone())
            .collect();
        #[cfg(feature = "xdp")]
        check_tracked_flowtables(&config, &mut backend, &xdp_tracked)?;
        #[cfg(feature = "xdp")]
        let xdp = if config.xdp.rules.is_empty() {
            None
        } else {
            Some(XdpManager::new(&config, xdp_filters)?)
        };
        #[cfg(not(feature = "xdp"))]
        if !config.xdp.rules.is_empty() {
            bail!("XDP rules were configured, but this cidrwall build has no XDP support");
        }
        #[cfg(feature = "tc")]
        let tc = if config.tc.rules.is_empty() {
            None
        } else {
            Some(TcManager::new(&config, tc_lists)?)
        };
        #[cfg(not(feature = "tc"))]
        if !config.tc.rules.is_empty() {
            bail!("TC rules were configured, but this cidrwall build has no TC support");
        }
        let metrics = Metrics::default();
        for list in config.nftables_lists() {
            metrics.configure_nftables(
                &list,
                rules
                    .iter()
                    .filter(|rule| rule.list == list)
                    .flat_map(|rule| rule.ingress.iter().chain(rule.egress.iter()))
                    .cloned()
                    .collect(),
            );
        }
        #[cfg(feature = "xdp")]
        if let Some(xdp) = &xdp {
            metrics.configure_ebpf(Engine::Xdp, config.xdp_lists());
            metrics.set_interfaces(Engine::Xdp, xdp.interfaces().clone());
        }
        #[cfg(feature = "tc")]
        if let Some(tc) = &tc {
            metrics.configure_ebpf(Engine::Tc, config.tc_lists());
            metrics.set_interfaces(Engine::Tc, tc.interfaces().clone());
        }
        Ok(Self {
            config,
            rules,
            protected,
            active: None,
            backend,
            metrics,
            nft_started: false,
            #[cfg(feature = "xdp")]
            xdp,
            #[cfg(feature = "xdp")]
            xdp_started: false,
            #[cfg(feature = "xdp")]
            xdp_tracked,
            #[cfg(feature = "tc")]
            tc,
            #[cfg(feature = "tc")]
            tc_started: false,
            #[cfg(feature = "tc")]
            tc_protected,
        })
    }

    pub fn start(mut self) -> Result<()> {
        metrics::spawn(&self.config.metrics.listen, &self.config, &self.metrics)?;
        status::spawn(&self.config, &self.metrics)?;
        // Watch before loading: an update that lands during a long initial load must not be missed.
        let result = self.watch_files().and_then(|(_watcher, events)| {
            self.initial_load()?;
            self.run(&events)
        });
        let mut cleanup_errors = Vec::new();
        #[cfg(feature = "xdp")]
        if self.xdp_started
            && self.config.xdp.cleanup_on_exit
            && let Some(xdp) = self.xdp.take()
            && let Err(error) = xdp.cleanup()
        {
            cleanup_errors.push(anyhow::anyhow!("XDP cleanup failed: {error:#}"));
        }
        #[cfg(feature = "tc")]
        if self.tc_started
            && self.config.tc.cleanup_on_exit
            && let Some(tc) = self.tc.take()
            && let Err(error) = tc.cleanup()
        {
            cleanup_errors.push(anyhow::anyhow!("TC cleanup failed: {error:#}"));
        }
        if self.nft_started
            && self.config.nftables.cleanup_on_exit
            && let Err(error) = self.backend.cleanup(&self.config)
        {
            cleanup_errors.push(anyhow::anyhow!("nftables cleanup failed: {error}"));
        }
        match (result, cleanup_errors.is_empty()) {
            (Ok(()), true) => Ok(()),
            (Ok(()), false) => Err(cleanup_errors.remove(0)),
            (Err(error), true) => Err(error),
            (Err(error), false) => Err(error.context(format!(
                "cleanup also failed: {:#}",
                cleanup_errors.remove(0)
            ))),
        }
    }

    fn initial_load(&mut self) -> Result<()> {
        if !self.rules.is_empty() {
            log::info!(
                "blocklist load triggered: reason=startup table=inet {}",
                self.config.nftables.table
            );
            match self.backend.layout_status(&self.config)? {
                LayoutStatus::Absent => self.backend.bootstrap(&self.config, &self.rules)?,
                LayoutStatus::Current => {}
                LayoutStatus::Previous => {
                    log::warn!(
                        "converting table inet {} from an earlier version; its rules stay in force until the lists are loaded",
                        self.config.nftables.table
                    );
                    // Without rules this only adds what is missing beside the old objects.
                    self.backend.bootstrap(&self.config, &[])?;
                }
                LayoutStatus::Incompatible => bail!(
                    "table inet {} uses an unsupported pre-generation layout; remove it before starting cidrwall",
                    self.config.nftables.table
                ),
            }
            self.nft_started = true;
            self.replace_all("startup")
                .context("startup could not activate and verify the configured lists")?;
        }
        #[cfg(feature = "xdp")]
        if let Some(xdp) = &mut self.xdp {
            self.xdp_started = true;
            let stats = xdp
                .reload(&self.config, "startup")
                .context("startup could not activate the XDP lists")?;
            self.metrics.applied_ebpf(Engine::Xdp, stats);
            self.count_flows();
        }
        #[cfg(feature = "tc")]
        if let Some(tc) = &mut self.tc {
            let stats = tc
                .reload(&self.config, "startup")
                .context("startup could not activate the TC lists")?;
            self.metrics.applied_ebpf(Engine::Tc, stats);
            tc.activate()
                .context("startup could not attach the TCX egress program")?;
            self.tc_started = true;
        }
        Ok(())
    }

    fn stage(&mut self, list: &ListName, reason: &str) -> Result<ListGeneration> {
        let path = self.config.list_path(list)?.to_path_buf();
        let reader = open_list(&path)?;
        let mut stage = self.backend.begin_stage(&self.config, list)?;
        log::info!(
            "staging list: reason={reason} list={list} path={} ipv4_set={} ipv6_set={}",
            path.display(),
            stage.ipv4_set,
            stage.ipv6_set
        );
        let result = blocklist::stream_chunks(
            reader,
            self.config.nftables.populate_batch_elements as usize,
            |chunk| {
                self.backend
                    .populate(&self.config, &stage, chunk)
                    .map_err(Into::into)
            },
        )
        .with_context(|| format!("stage {}", path.display()));
        match result {
            Ok(stats) => {
                log::info!(
                    "staged list: reason={reason} list={list} path={} source_cidrs={} set_elements={} boundary_elements={} ipv4_set_elements={} ipv4_boundary_elements={} ipv6_set_elements={} ipv6_boundary_elements={} ipv4_set={} ipv6_set={}",
                    path.display(),
                    stats.cidrs,
                    stats.ipv4_intervals + stats.ipv6_intervals,
                    stats.ipv4_boundaries + stats.ipv6_boundaries,
                    stats.ipv4_intervals,
                    stats.ipv4_boundaries,
                    stats.ipv6_intervals,
                    stats.ipv6_boundaries,
                    stage.ipv4_set,
                    stage.ipv6_set
                );
                apply_stats(&mut stage, stats);
                Ok(stage)
            }
            Err(error) => {
                if let Err(cleanup) = self.backend.discard(&self.config, &stage) {
                    log::error!("failed to discard rejected staging sets: {cleanup}");
                }
                Err(error)
            }
        }
    }

    fn replace_all(&mut self, reason: &str) -> Result<()> {
        let lists = self.config.nftables_lists();
        if self.active.is_some() {
            log::info!("sequential list replacement triggered: reason={reason}");
            for list in &lists {
                self.reload_nft_for(list, reason)?;
            }
            let active = self
                .active
                .clone()
                .context("replacement did not retain active state")?;
            self.verify_candidate(&active, None, reason)?;
            log::info!("sequential list replacement complete: reason={reason}");
            return Ok(());
        }

        let mut candidate = ActiveGenerations::default();
        for list in &lists {
            match self.stage(list, reason) {
                Ok(stage) => candidate.set(stage),
                Err(error) => {
                    self.discard_all(&candidate);
                    return Err(error);
                }
            }
        }
        if let Err(error) = self.verify_candidate(&candidate, None, reason) {
            self.discard_all(&candidate);
            return Err(error);
        }
        if let Err(error) = self
            .backend
            .activate_initial(&self.config, &self.rules, &candidate)
        {
            self.discard_all(&candidate);
            return Err(error.into());
        }
        for generation in candidate.iter() {
            self.metrics.applied_nftables(generation);
            log_activation(generation, reason);
        }
        self.active = Some(candidate);
        self.cleanup_obsolete(reason);
        // Tests and operators wait for this line: every nftables rule is now in force.
        log::info!("activated all nftables lists: reason={reason}");
        Ok(())
    }

    fn discard_all(&mut self, stages: &ActiveGenerations) {
        for stage in stages.iter() {
            if let Err(error) = self.backend.discard(&self.config, stage) {
                log::error!("failed to discard staging sets: {error}");
            }
        }
    }

    fn cleanup_obsolete(&mut self, reason: &str) {
        let Some(active) = &self.active else { return };
        match self
            .backend
            .cleanup_obsolete(&self.config, &self.rules, active)
        {
            Ok(()) => log::info!("obsolete generation cleanup complete: reason={reason}"),
            Err(error) => log::error!("obsolete generation cleanup deferred: {error}"),
        }
    }

    pub fn reload(&mut self, list: &ListName) -> Result<()> {
        self.reload_backends(&[list.clone()].into(), "requested reload")
    }

    fn reload_nft_for(&mut self, list: &ListName, reason: &str) -> Result<()> {
        let Some(mut candidate) = self.active.clone() else {
            return self.replace_all(reason);
        };
        log::info!("list reload triggered: reason={reason} list={list}");
        let stage = self.stage(list, reason)?;
        candidate.set(stage.clone());
        if let Err(error) = self.verify_candidate(&candidate, Some(list), reason) {
            if let Err(cleanup) = self.backend.discard(&self.config, &stage) {
                log::error!("failed to discard unhealthy staging sets: {cleanup}");
            }
            return Err(error);
        }
        if let Err(error) = self
            .backend
            .activate_list(&self.config, &self.rules, &stage)
        {
            if let Err(cleanup) = self.backend.discard(&self.config, &stage) {
                log::error!("failed to discard unactivated staging sets: {cleanup}");
            }
            return Err(error.into());
        }
        self.active = Some(candidate);
        self.metrics.applied_nftables(&stage);
        self.cleanup_obsolete(reason);
        log_activation(&stage, reason);
        Ok(())
    }

    /// Check the sets in `candidate`. When one list is `replaced`, damage to others is left for
    /// their own reload.
    fn verify_candidate(
        &mut self,
        candidate: &ActiveGenerations,
        replaced: Option<&ListName>,
        reason: &str,
    ) -> Result<()> {
        let health = self.backend.health(&self.config, candidate)?;
        let healthy = match (&health, replaced) {
            (Health::Healthy, _) => true,
            (Health::Damaged(lists), Some(replaced)) => !lists.contains(replaced),
            _ => false,
        };
        let list = replaced.map_or("all", ListName::as_str);
        if !healthy {
            bail!(
                "staged lists failed immediate health verification: list={list} health={health:?} candidate={candidate:?}"
            );
        }
        log::info!("staged list health verified: reason={reason} list={list} health={health:?}");
        Ok(())
    }

    fn watch_files(&self) -> Result<(RecommendedWatcher, mpsc::Receiver<notify::Result<Event>>)> {
        let (tx, rx) = mpsc::channel();
        let mut watcher: RecommendedWatcher = notify::recommended_watcher(move |event| {
            let _ = tx.send(event);
        })?;
        let mut watched = BTreeSet::new();
        for list in self.config.used_lists() {
            let path = self.config.list_path(&list)?;
            let parent = path
                .parent()
                .with_context(|| format!("list {list} must name a file"))?;
            if watched.insert(parent.to_path_buf()) {
                watcher.watch(parent, RecursiveMode::NonRecursive)?;
            }
        }
        Ok((watcher, rx))
    }

    fn run(&mut self, events: &mpsc::Receiver<notify::Result<Event>>) -> Result<()> {
        let stopping = Arc::new(AtomicBool::new(false));
        for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
            signal_hook::flag::register(signal, Arc::clone(&stopping))?;
        }
        let mut files = Vec::new();
        for list in self.config.used_lists() {
            files.push((self.config.list_path(&list)?.to_path_buf(), list));
        }
        // All changed lists share one deadline. A tool that rewrites several files then causes
        // one rebuild of the merged eBPF maps instead of one for each file.
        let mut pending = BTreeSet::new();
        let mut deadline = Instant::now();
        let mut next_reconcile = Instant::now() + self.config.reconcile();
        while !stopping.load(Ordering::Relaxed) {
            match events.recv_timeout(Duration::from_millis(100)) {
                Ok(Ok(event)) => {
                    let changed = changed_lists(&event, &files);
                    if !changed.is_empty() {
                        pending.extend(changed);
                        deadline = Instant::now() + self.config.debounce();
                    }
                }
                Ok(Err(error)) => log::error!("filesystem watcher error: {error}"),
                Err(mpsc::RecvTimeoutError::Disconnected) => bail!("filesystem watcher stopped"),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            let now = Instant::now();
            if !pending.is_empty() && deadline <= now {
                let due = std::mem::take(&mut pending);
                if let Err(error) = self.reload_backends(&due, "filesystem change") {
                    log::error!("list reload rejected; the active lists are retained: {error:#}");
                }
            }
            if now >= next_reconcile {
                log::debug!(
                    "reconciliation triggered: reason=periodic interval_secs={}",
                    self.config.runtime.reconcile_secs
                );
                if let Err(error) = self.reconcile() {
                    self.metrics.reconcile_failed();
                    log::error!(
                        "table reconciliation failed; current generation retained: {error:#}"
                    );
                }
                #[cfg(feature = "xdp")]
                if let Some(xdp) = &self.xdp {
                    self.metrics
                        .set_interfaces(Engine::Xdp, xdp.interfaces().clone());
                }
                #[cfg(feature = "tc")]
                if let Some(tc) = &self.tc {
                    self.metrics
                        .set_interfaces(Engine::Tc, tc.interfaces().clone());
                }
                next_reconcile = now + self.config.reconcile();
            }
        }
        log::info!("shutdown requested; preserving configured kernel state");
        Ok(())
    }

    fn reconcile(&mut self) -> Result<()> {
        let mut errors = Vec::new();
        if !self.rules.is_empty()
            && let Err(error) = check_flowtables(&self.config, &mut self.backend, &self.protected)
                .and_then(|()| self.reconcile_nft())
        {
            errors.push(error);
        }
        #[cfg(feature = "xdp")]
        if let Some(xdp) = &mut self.xdp
            && let Err(error) =
                check_tracked_flowtables(&self.config, &mut self.backend, &self.xdp_tracked)
                    .and_then(|()| xdp.reconcile())
        {
            errors.push(error.context("XDP reconciliation failed"));
        }
        #[cfg(feature = "xdp")]
        self.count_flows();
        #[cfg(feature = "tc")]
        if let Some(tc) = &mut self.tc
            && let Err(error) =
                check_tc_flowtables(&self.config, &mut self.backend, &self.tc_protected)
                    .and_then(|()| tc.reconcile())
        {
            errors.push(error.context("TC reconciliation failed"));
        }
        combine(errors)
    }

    /// Publish how full the flow table is. Only informative, so a failure is no more than logged.
    #[cfg(feature = "xdp")]
    fn count_flows(&self) {
        if !self.config.tracks_flows() {
            return;
        }
        let capacity = self.config.xdp.flow_max_entries.into();
        match self.xdp.as_ref().map(XdpManager::live_flows) {
            Some(Ok(live)) => self.metrics.set_flows(live, capacity),
            Some(Err(error)) => log::warn!("could not count tracked flows: {error:#}"),
            None => {}
        }
    }

    fn reload_backends(&mut self, lists: &BTreeSet<ListName>, reason: &str) -> Result<()> {
        let mut errors = Vec::new();
        for list in self.config.nftables_lists().intersection(lists) {
            if let Err(error) = self.reload_nft_for(list, reason) {
                self.metrics.apply_failed(Engine::Nftables, Some(list));
                errors.push(error);
            }
        }
        #[cfg(feature = "xdp")]
        if let Some(xdp) = &mut self.xdp
            && !self.config.xdp_lists().is_disjoint(lists)
        {
            match xdp.reload(&self.config, reason) {
                Ok(stats) => self.metrics.applied_ebpf(Engine::Xdp, stats),
                Err(error) => {
                    self.metrics.apply_failed(Engine::Xdp, None);
                    errors.push(error);
                }
            }
        }
        #[cfg(feature = "tc")]
        if let Some(tc) = &mut self.tc
            && !self.config.tc_lists().is_disjoint(lists)
        {
            match tc.reload(&self.config, reason) {
                Ok(stats) => self.metrics.applied_ebpf(Engine::Tc, stats),
                Err(error) => {
                    self.metrics.apply_failed(Engine::Tc, None);
                    errors.push(error);
                }
            }
        }
        combine(errors)
    }

    fn reconcile_nft(&mut self) -> Result<()> {
        let Some(active) = self.active.clone() else {
            log::warn!("reconciliation found no active generation; repopulating every list");
            return self.replace_all("periodic reconciliation found no active generation");
        };
        match self.backend.layout_status(&self.config)? {
            LayoutStatus::Absent => {
                log::warn!(
                    "reconciliation found table inet {} absent; repopulating every list",
                    self.config.nftables.table
                );
                self.backend.bootstrap(&self.config, &self.rules)?;
                self.active = None;
                return self.replace_all("periodic reconciliation found table absent");
            }
            LayoutStatus::Previous | LayoutStatus::Incompatible => bail!(
                "table inet {} lost its generation-layout marker; refusing to modify an unversioned table",
                self.config.nftables.table
            ),
            LayoutStatus::Current => {}
        }
        match self.backend.health(&self.config, &active)? {
            Health::Healthy => {
                self.backend
                    .repair_rules(&self.config, &self.rules, &active)?;
                log::debug!(
                    "reconciliation complete: generation sets healthy; rules_refreshed=true sets_repopulated=false active={active:?}"
                );
            }
            Health::Damaged(lists) => {
                for list in &lists {
                    self.reload_nft_for(list, "periodic reconciliation found set damage")?;
                }
            }
            Health::LayoutDamaged => {
                log::warn!(
                    "reconciliation found the table's layout damaged; repopulating every list"
                );
                self.replace_all("periodic reconciliation found layout damage")?;
            }
        }
        Ok(())
    }
}

fn log_activation(generation: &ListGeneration, reason: &str) {
    log::info!(
        "activated nftables list: reason={reason} list={} ipv4_set={} ipv4_set_elements={} ipv4_boundary_elements={} ipv6_set={} ipv6_set_elements={} ipv6_boundary_elements={}",
        generation.list,
        generation.ipv4_set,
        generation.ipv4_intervals,
        generation.ipv4_boundaries,
        generation.ipv6_set,
        generation.ipv6_intervals,
        generation.ipv6_boundaries
    );
}

/// The first error, naming the others so none is lost.
fn combine(errors: Vec<anyhow::Error>) -> Result<()> {
    let mut errors = errors.into_iter();
    let Some(first) = errors.next() else {
        return Ok(());
    };
    for other in errors {
        log::error!("also failed: {other:#}");
    }
    Err(first)
}

fn check_flowtables<B: Backend>(
    config: &Config,
    backend: &mut B,
    protected: &BTreeSet<String>,
) -> Result<()> {
    if config.nftables.allow_flowtable_bypass {
        return Ok(());
    }
    let conflicts = backend.flowtable_conflicts(protected)?;
    if !conflicts.is_empty() {
        return Err(BackendError::FlowtableBypass(conflicts).into());
    }
    Ok(())
}

/// Hardware-offloaded packets skip the egress hook, so their flows would never be recorded.
#[cfg(feature = "xdp")]
fn check_tracked_flowtables<B: Backend>(
    config: &Config,
    backend: &mut B,
    tracked: &BTreeSet<String>,
) -> Result<()> {
    if tracked.is_empty() || config.xdp.allow_hardware_flowtable_bypass {
        return Ok(());
    }
    let conflicts = backend.hardware_flowtable_conflicts(tracked).with_context(|| {
        "XDP flow tracking's hardware-flowtable check requires native-netlink support; set xdp.allow_hardware_flowtable_bypass = true only when lost UDP replies are acceptable"
    })?;
    if !conflicts.is_empty() {
        return Err(BackendError::TrackedHardwareFlowtable(conflicts).into());
    }
    Ok(())
}

#[cfg(feature = "tc")]
fn check_tc_flowtables<B: Backend>(
    config: &Config,
    backend: &mut B,
    protected: &BTreeSet<String>,
) -> Result<()> {
    if config.tc.allow_hardware_flowtable_bypass {
        return Ok(());
    }
    let conflicts = backend.hardware_flowtable_conflicts(protected).with_context(|| {
        "TC hardware-flowtable safety check requires native-netlink support; set tc.allow_hardware_flowtable_bypass = true only when bypass is acceptable"
    })?;
    if !conflicts.is_empty() {
        return Err(BackendError::HardwareFlowtableBypass(conflicts).into());
    }
    Ok(())
}

/// The lists whose files an event touched.
fn changed_lists(event: &Event, files: &[(PathBuf, ListName)]) -> BTreeSet<ListName> {
    if matches!(event.kind, notify::EventKind::Access(_)) {
        return BTreeSet::new();
    }
    files
        .iter()
        .filter(|(file, _)| event.paths.iter().any(|path| same_target(path, file)))
        .map(|(_, list)| list.clone())
        .collect()
}

fn same_target(event_path: &Path, target: &Path) -> bool {
    event_path == target
        || (event_path.parent() == target.parent() && event_path.file_name() == target.file_name())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{Files, Nftables, RuleMapping, Rules, Runtime, Tc, Xdp},
        netlink::test_backend::MemoryBackend,
    };
    use notify::{
        EventKind,
        event::{ModifyKind, RenameMode},
    };
    use std::{collections::VecDeque, fs, path::PathBuf};

    fn config(root: &Path) -> Config {
        fs::write(root.join("zones.json"), r#"{"WAN":["eth0"]}"#).unwrap();
        Config {
            files: Files {
                zones: Some(root.join("zones.json")),
            },
            lists: ["inbound", "outbound"]
                .map(|list| (name(list), root.join(format!("{list}.txt"))))
                .into(),
            zones: None,
            nftables: Nftables::default(),
            xdp: Xdp::default(),
            tc: Tc::default(),
            runtime: Runtime::default(),
            metrics: Default::default(),
            status: Default::default(),
            rules: Rules {
                input: vec![RuleMapping {
                    list: name("inbound"),
                    address: None,
                    ingress_zones: vec!["WAN".into()],
                    egress_zones: vec![],
                    connections: Default::default(),
                }],
                forward: vec![],
                output: vec![RuleMapping {
                    list: name("outbound"),
                    address: None,
                    ingress_zones: vec![],
                    egress_zones: vec![],
                    connections: Default::default(),
                }],
            },
        }
    }

    fn name(value: &str) -> ListName {
        value.parse().unwrap()
    }

    fn path<'a>(config: &'a Config, list: &str) -> &'a Path {
        config.list_path(&name(list)).unwrap()
    }

    fn changed(kind: EventKind, paths: &[&str]) -> Vec<String> {
        let event = Event {
            kind,
            paths: paths.iter().map(PathBuf::from).collect(),
            attrs: Default::default(),
        };
        // Two names may share a file.
        let files = [
            ("a", "/lists/a.txt"),
            ("b", "/lists/b.txt"),
            ("c", "/lists/a.txt"),
        ]
        .map(|(list, path)| (PathBuf::from(path), name(list)));
        changed_lists(&event, &files)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn events_name_the_lists_they_changed() {
        let rename = EventKind::Modify(ModifyKind::Name(RenameMode::Both));
        let write = EventKind::Modify(ModifyKind::Data(notify::event::DataChange::Any));
        let read = EventKind::Access(notify::event::AccessKind::Close(
            notify::event::AccessMode::Read,
        ));
        assert_eq!(
            changed(rename, &["/lists/.a.tmp", "/lists/a.txt"]),
            ["a", "c"]
        );
        assert_eq!(changed(write, &["/lists/b.txt"]), ["b"]);
        assert!(changed(write, &["/lists/other.txt"]).is_empty());
        assert!(changed(read, &["/lists/a.txt"]).is_empty());
    }

    #[cfg(feature = "tc")]
    #[test]
    fn rejects_only_hardware_flowtables_for_tc() {
        let mut config = config(Path::new("/tmp"));
        let protected = ["eth0".to_owned()].into_iter().collect();
        let mut backend = MemoryBackend {
            flowtable_interfaces: ["eth0".to_owned()].into_iter().collect(),
            ..MemoryBackend::default()
        };
        check_tc_flowtables(&config, &mut backend, &protected).unwrap();

        backend.hardware_flowtable_interfaces = ["eth0".to_owned()].into_iter().collect();
        assert!(
            check_tc_flowtables(&config, &mut backend, &protected)
                .unwrap_err()
                .to_string()
                .contains("hardware-offloaded")
        );

        config.tc.allow_hardware_flowtable_bypass = true;
        check_tc_flowtables(&config, &mut backend, &protected).unwrap();
    }

    #[test]
    fn stages_only_referenced_lists() {
        let root = tempfile::tempdir().unwrap();
        let mut cfg = config(root.path());
        cfg.lists.remove(&name("outbound"));
        cfg.rules.output.clear();
        fs::write(path(&cfg, "inbound"), "10.0.0.0/8\n").unwrap();
        cfg.validate(false).unwrap();

        let mut daemon = Daemon::new(cfg, MemoryBackend::default()).unwrap();
        daemon.initial_load().unwrap();

        let active = daemon.active.as_ref().unwrap();
        assert!(active.get(&name("inbound")).is_some());
        assert!(active.get(&name("outbound")).is_none());
        assert_eq!(daemon.backend.generation, 1);
    }

    #[test]
    fn accepts_an_explicitly_empty_list() {
        let root = tempfile::tempdir().unwrap();
        let mut cfg = config(root.path());
        cfg.lists.remove(&name("outbound"));
        cfg.rules.output.clear();
        fs::write(path(&cfg, "inbound"), "# intentionally empty\n").unwrap();

        let mut daemon = Daemon::new(cfg, MemoryBackend::default()).unwrap();
        daemon.initial_load().unwrap();

        let inbound = daemon
            .active
            .as_ref()
            .and_then(|active| active.get(&name("inbound")))
            .unwrap();
        assert_eq!(inbound.ipv4_intervals, 0);
        assert_eq!(inbound.ipv6_intervals, 0);
        assert!(daemon.backend.chunks.is_empty());
    }

    #[test]
    fn failed_activation_does_not_advance_active_generation() {
        let root = tempfile::tempdir().unwrap();
        let cfg = config(root.path());
        fs::write(path(&cfg, "inbound"), "10.0.0.0/8\n").unwrap();
        fs::write(path(&cfg, "outbound"), "2001:db8::/32\n").unwrap();
        let mut daemon = Daemon::new(cfg, MemoryBackend::default()).unwrap();
        daemon.initial_load().unwrap();
        let old = daemon.active.clone();
        fs::write(path(&daemon.config, "inbound"), "192.0.2.0/24\n").unwrap();
        daemon.backend.fail_next = true;
        assert!(daemon.reload(&name("inbound")).is_err());
        assert_eq!(daemon.active, old);
    }

    #[test]
    fn late_parse_failure_after_a_chunk_preserves_active_generation() {
        let root = tempfile::tempdir().unwrap();
        let mut cfg = config(root.path());
        cfg.nftables.populate_batch_elements = 2;
        fs::write(path(&cfg, "inbound"), "10.0.0.0/32\n").unwrap();
        fs::write(path(&cfg, "outbound"), "2001:db8::/128\n").unwrap();
        let mut daemon = Daemon::new(cfg, MemoryBackend::default()).unwrap();
        daemon.initial_load().unwrap();
        let old = daemon.active.clone();
        let chunks_before = daemon.backend.chunks.len();
        fs::write(
            path(&daemon.config, "inbound"),
            "10.0.0.2/32\n10.0.0.4/32\nnot-a-cidr\n",
        )
        .unwrap();
        assert!(daemon.reload(&name("inbound")).is_err());
        assert_eq!(daemon.active, old);
        assert!(daemon.backend.chunks.len() > chunks_before);
        assert!(daemon.backend.chunks.iter().all(|count| *count <= 2));
    }

    #[test]
    fn incompatible_layout_fails_without_bootstrapping() {
        let root = tempfile::tempdir().unwrap();
        let cfg = config(root.path());
        fs::write(path(&cfg, "inbound"), "10.0.0.0/8\n").unwrap();
        fs::write(path(&cfg, "outbound"), "2001:db8::/32\n").unwrap();
        let backend = MemoryBackend {
            layout: Some(LayoutStatus::Incompatible),
            ..Default::default()
        };
        let mut daemon = Daemon::new(cfg, backend).unwrap();
        let error = daemon.initial_load().unwrap_err().to_string();
        assert!(error.contains("unsupported pre-generation layout"));
        assert_eq!(daemon.backend.layout, Some(LayoutStatus::Incompatible));
        assert!(daemon.backend.chunks.is_empty());
    }

    #[test]
    fn healthy_reconciliation_refreshes_rules_without_repopulating_sets() {
        let root = tempfile::tempdir().unwrap();
        let cfg = config(root.path());
        fs::write(path(&cfg, "inbound"), "10.0.0.0/8\n").unwrap();
        fs::write(path(&cfg, "outbound"), "2001:db8::/32\n").unwrap();
        let mut daemon = Daemon::new(cfg, MemoryBackend::default()).unwrap();
        daemon.initial_load().unwrap();
        let active = daemon.active.clone();
        let chunks = daemon.backend.chunks.clone();
        let generation = daemon.backend.generation;

        daemon.reconcile().unwrap();

        assert_eq!(daemon.active, active);
        assert_eq!(daemon.backend.chunks, chunks);
        assert_eq!(daemon.backend.generation, generation);
        assert_eq!(daemon.backend.repairs, 1);
    }

    #[test]
    fn damaged_inbound_reconciliation_repopulates_only_inbound_sets() {
        let root = tempfile::tempdir().unwrap();
        let cfg = config(root.path());
        fs::write(path(&cfg, "inbound"), "10.0.0.0/8\n").unwrap();
        fs::write(path(&cfg, "outbound"), "2001:db8::/32\n").unwrap();
        let mut daemon = Daemon::new(cfg, MemoryBackend::default()).unwrap();
        daemon.initial_load().unwrap();
        let old = daemon.active.clone().unwrap();
        let generation = daemon.backend.generation;
        daemon.backend.health_sequence =
            VecDeque::from([Health::Damaged([name("inbound")].into()), Health::Healthy]);

        daemon.reconcile().unwrap();

        let active = daemon.active.as_ref().unwrap();
        assert_ne!(active.get(&name("inbound")), old.get(&name("inbound")));
        assert_eq!(active.get(&name("outbound")), old.get(&name("outbound")));
        assert_eq!(daemon.backend.generation, generation + 1);
        assert_eq!(daemon.backend.repairs, 0);
    }

    #[test]
    fn layout_damage_replaces_and_cleans_lists_sequentially() {
        let root = tempfile::tempdir().unwrap();
        let cfg = config(root.path());
        fs::write(path(&cfg, "inbound"), "10.0.0.0/8\n").unwrap();
        fs::write(path(&cfg, "outbound"), "2001:db8::/32\n").unwrap();
        let mut daemon = Daemon::new(cfg, MemoryBackend::default()).unwrap();
        daemon.initial_load().unwrap();
        let old = daemon.active.clone().unwrap();
        daemon.backend.activations.clear();
        daemon.backend.cleanups.clear();
        daemon.backend.health_sequence = VecDeque::from([
            Health::LayoutDamaged,
            Health::Damaged([name("outbound")].into()),
            Health::Healthy,
            Health::Healthy,
        ]);

        daemon.reconcile().unwrap();

        let active = daemon.active.as_ref().unwrap();
        assert_ne!(active.get(&name("inbound")), old.get(&name("inbound")));
        assert_ne!(active.get(&name("outbound")), old.get(&name("outbound")));
        assert_eq!(
            daemon.backend.activations,
            [name("inbound"), name("outbound")]
        );
        assert_eq!(daemon.backend.cleanups.len(), 2);
        assert_ne!(
            daemon.backend.cleanups[0].get(&name("inbound")),
            old.get(&name("inbound"))
        );
        assert_eq!(
            daemon.backend.cleanups[0].get(&name("outbound")),
            old.get(&name("outbound"))
        );
        assert_eq!(daemon.backend.cleanups[1], *active);
    }

    #[test]
    fn immediate_health_failure_rejects_staged_generation() {
        let root = tempfile::tempdir().unwrap();
        let cfg = config(root.path());
        fs::write(path(&cfg, "inbound"), "10.0.0.0/8\n").unwrap();
        fs::write(path(&cfg, "outbound"), "2001:db8::/32\n").unwrap();
        let mut daemon = Daemon::new(cfg, MemoryBackend::default()).unwrap();
        daemon.initial_load().unwrap();
        let old = daemon.active.clone();
        daemon.backend.health = Some(Health::Damaged([name("inbound")].into()));

        let error = daemon.reload(&name("inbound")).unwrap_err().to_string();

        assert!(error.contains("failed immediate health verification"));
        assert_eq!(daemon.active, old);
    }

    #[test]
    fn unhealthy_startup_returns_error_without_activating_generation() {
        let root = tempfile::tempdir().unwrap();
        let cfg = config(root.path());
        fs::write(path(&cfg, "inbound"), "10.0.0.0/8\n").unwrap();
        fs::write(path(&cfg, "outbound"), "2001:db8::/32\n").unwrap();
        let backend = MemoryBackend {
            health: Some(Health::Damaged([name("inbound")].into())),
            ..Default::default()
        };
        let mut daemon = Daemon::new(cfg, backend).unwrap();

        let error = daemon.initial_load().unwrap_err().to_string();

        assert!(error.contains("startup could not activate and verify the configured lists"));
        assert!(daemon.active.is_none());
        assert!(daemon.backend.active.is_none());
    }
}
