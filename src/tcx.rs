//! Pinned TCX egress links, shared by the TC blocklist and XDP flow tracking.

use anyhow::{Context, Result, anyhow};
use aya::{
    Ebpf,
    programs::{
        LinkOrder, SchedClassifier, TcAttach, TcAttachType,
        links::{FdLink, PinnedLink},
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

/// Links for one egress program, pinned by ifindex so they outlive the daemon.
pub struct TcxLinks {
    program: &'static str,
    dir: PathBuf,
    first: bool,
    links: BTreeMap<u32, PinnedLink>,
}

impl TcxLinks {
    pub fn new(program: &'static str, dir: PathBuf, first: bool) -> Self {
        Self {
            program,
            dir,
            first,
            links: BTreeMap::new(),
        }
    }

    /// Attach this process's program to exactly `interfaces`. Each new link is live before the
    /// one it replaces goes away, so traffic is never left unprocessed.
    pub fn replace(&mut self, ebpf: &mut Ebpf, interfaces: &BTreeMap<u32, String>) -> Result<()> {
        for (ifindex, path) in pinned(&self.dir)? {
            if !interfaces.contains_key(&ifindex) {
                drop(PinnedLink::from_pin(&path)?.unpin()?);
            }
        }
        for (ifindex, name) in interfaces {
            let path = self.path(*ifindex);
            let old = path
                .exists()
                .then(|| PinnedLink::from_pin(&path))
                .transpose()?;
            let new = self.attach(ebpf, name, *ifindex)?;
            let link = if let Some(old) = old {
                let old_fd = old.unpin().context("unpin replaced TCX link")?;
                match new.pin(&path) {
                    Ok(link) => link,
                    Err(error) => {
                        let _ = old_fd.pin(&path);
                        return Err(error.into());
                    }
                }
            } else {
                new.pin(&path)?
            };
            self.links.insert(*ifindex, link);
        }
        Ok(())
    }

    /// Drop links to interfaces that are gone and attach to those without a link.
    pub fn repair(&mut self, ebpf: &mut Ebpf, interfaces: &BTreeMap<u32, String>) -> Result<()> {
        let obsolete: BTreeSet<_> = self
            .links
            .keys()
            .filter(|ifindex| !interfaces.contains_key(ifindex))
            .copied()
            .collect();
        for ifindex in obsolete {
            if let Some(link) = self.links.remove(&ifindex) {
                drop(link.unpin().context("unpin obsolete TCX link")?);
            }
        }
        let mut attached = Vec::new();
        for (ifindex, name) in interfaces {
            if self.links.contains_key(ifindex) {
                continue;
            }
            match self.attach(ebpf, name, *ifindex) {
                Ok(link) => {
                    let link = link.pin(self.path(*ifindex))?;
                    self.links.insert(*ifindex, link);
                    attached.push(*ifindex);
                }
                Err(error) => {
                    for ifindex in attached {
                        if let Some(link) = self.links.remove(&ifindex)
                            && let Err(cleanup) = link.unpin()
                        {
                            log::error!("failed to roll back TCX link {ifindex}: {cleanup}");
                        }
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    pub fn detach(&mut self) -> Result<()> {
        for (_, link) in std::mem::take(&mut self.links) {
            drop(link.unpin().context("unpin TCX link")?);
        }
        Ok(())
    }

    fn attach(&self, ebpf: &mut Ebpf, name: &str, ifindex: u32) -> Result<FdLink> {
        let program: &mut SchedClassifier = ebpf
            .program_mut(self.program)
            .with_context(|| format!("eBPF object has no {} program", self.program))?
            .try_into()?;
        let order = if self.first {
            LinkOrder::first()
        } else {
            LinkOrder::last()
        };
        let id = program
            .attach(
                ifindex,
                TcAttach::Tcx {
                    attach_type: TcAttachType::Egress,
                    order,
                },
            )
            .with_context(|| {
                format!(
                    "attach TCX egress program {} to {name} (ifindex {ifindex}); TCX requires Linux 6.6 or newer",
                    self.program
                )
            })?;
        let link = program
            .take_link(id)?
            .try_into()
            .map_err(|_| anyhow!("kernel did not create a pinnable TCX link"))?;
        log::info!(
            "attached TCX: interface={name} ifindex={ifindex} program={}",
            self.program
        );
        Ok(link)
    }

    fn path(&self, ifindex: u32) -> PathBuf {
        self.dir.join(ifindex.to_string())
    }
}

/// Remove every pinned link in `dir`, for cleanup without a running daemon.
pub fn unpin_all(dir: &Path) -> Result<()> {
    for (_, path) in pinned(dir)? {
        drop(PinnedLink::from_pin(&path)?.unpin()?);
    }
    Ok(())
}

fn pinned(dir: &Path) -> Result<Vec<(u32, PathBuf)>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry?.path();
        let ifindex = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.parse().ok());
        if let Some(ifindex) = ifindex {
            found.push((ifindex, path));
        }
    }
    Ok(found)
}
