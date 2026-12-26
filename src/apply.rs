//! The root apply unit: `fleet apply <instance>` in
//! `fleetd-apply@<instance>.service`, an instance being `<release id>-<attempt>`.
//!
//! It trusts nothing the agent wrote but the release's own signature; the
//! agent's state can only skip the activation:
//!
//! ```text
//!  releases/<id>.json ──verify──> signed by an allowed signer, for this host
//!                                 or group, not older than the last applied?
//!  fixed store path of the hash ──> nix build path:…?narHash=<signed hash>
//!  agent wants another release? ──yes──> superseded
//!  build failed ──> rejected, unless offline
//!  activate: test, ping, switch|boot, or roll back
//!  outcome.json <── verdict, read by the agent
//! ```

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{anyhow, ensure};

use crate::config::Config;
use crate::release::{Release, Signed, Target};
use crate::state::{Outcome, Saved, Verdict};
use crate::store::{Store, write_atomic};
use crate::{nixos, source};

/// Bound of a file the agent wrote: a release or its state.
const MAX_FILE: u64 = 1 << 20;

/// Applies the release of `instance` and records the outcome.
pub async fn run(cfg: &Config, instance: &str) -> anyhow::Result<()> {
    // Instances share the `result` GC root and applied.json.
    let lock = File::create(cfg.apply_dir.join("lock"))?;
    lock.lock()?;

    let id = instance.split_once('-').map_or(instance, |(id, _)| id);
    let (verdict, error) = match apply(cfg, id).await {
        Ok(()) => (Verdict::Deployed, None),
        Err((verdict, e)) => (verdict, Some(format!("{e:#}"))),
    };
    if let Some(e) = &error {
        tracing::warn!("{id} {verdict:?}: {e}");
    } else {
        tracing::info!("{id} deployed");
    }
    let outcome = Outcome {
        instance: instance.to_owned(),
        verdict,
        error,
    };
    let path = cfg.apply_dir.join("outcome.json");
    write_atomic(&path, &serde_json::to_vec(&outcome)?, 0o644)
}

async fn apply(cfg: &Config, id: &str) -> Result<(), (Verdict, anyhow::Error)> {
    let rejected = |e: anyhow::Error| (Verdict::Rejected, e);
    let failed = |e: anyhow::Error| (Verdict::Failed, e);
    let store = Store::at(&cfg.state_dir);

    let bytes = read_bounded(&store.release(id), MAX_FILE).map_err(rejected)?;
    let signed: Signed = serde_json::from_slice(&bytes).map_err(|e| rejected(e.into()))?;
    let release = signed
        .verify(&cfg.allowed_signers)
        .await
        .map_err(rejected)?
        .release;
    let mut applied = Applied::load(&cfg.apply_dir);
    let check = || {
        ensure!(release.id() == id, "release is {}, not {id}", release.id());
        let ours = match &release.target {
            Target::Group(group) => *group == cfg.group,
            Target::Host(host) => *host == cfg.host,
        };
        ensure!(ours, "release targets {:?}", release.target);
        ensure!(
            release.seq >= applied.seq(&release),
            "a newer release was applied"
        );
        Ok(())
    };
    check().map_err(rejected)?;

    // Without connectivity now, a failed check after activation proves nothing.
    if !nixos::reachable(&cfg.connectivity_check, 10).await {
        return Err(failed(anyhow!("{} unreachable", cfg.connectivity_check)));
    }

    // Computed, not read from the agent: Nix checks the content when building.
    let path = source::store_path(&release.source).await.map_err(failed)?;
    let flake = source::flake_ref(&path, &release.source);
    let built = nixos::build(&flake, &cfg.host, Some(&cfg.apply_dir.join("result"))).await;
    if superseded(cfg, &store.state(), id) {
        let e = anyhow!("the host should run another release");
        return Err((Verdict::Superseded, e));
    }
    let built = match built {
        Ok(built) => built,
        // A build failing offline proves nothing about the release.
        Err(e) if !nixos::reachable(&cfg.connectivity_check, 10).await => return Err(failed(e)),
        Err(e) => return Err(rejected(e)),
    };
    nixos::activate(cfg, &built).await?;

    applied.record(&release);
    applied.save(&cfg.apply_dir).map_err(failed)
}

/// Whether the agent's state at `path` wants this host to run a release
/// other than `id`.
fn superseded(cfg: &Config, path: &Path, id: &str) -> bool {
    read_bounded(path, MAX_FILE)
        .and_then(|bytes| Ok(serde_json::from_slice::<Saved>(&bytes)?))
        .is_ok_and(|s| s.desired(&cfg.group).is_some_and(|v| v.release.id() != id))
}

/// Reads a regular file of at most `max` bytes, without following links.
fn read_bounded(path: &Path, max: u64) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_bounded(path, max)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Opens a regular file of at most `max` bytes, without following links.
fn open_bounded(path: &Path, max: u64) -> anyhow::Result<std::io::Take<File>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "{} is not a regular file", path.display());
    ensure!(meta.len() <= max, "{} is too large", path.display());
    Ok(file.take(max))
}

/// Sequence numbers of the newest releases applied, per group and for pins,
/// so the agent cannot roll this host back to an older signed release.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Applied(BTreeMap<String, u64>);

impl Applied {
    fn load(dir: &Path) -> Self {
        std::fs::read(dir.join("applied.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn save(&self, dir: &Path) -> anyhow::Result<()> {
        write_atomic(&dir.join("applied.json"), &serde_json::to_vec(self)?, 0o644)
    }

    fn seq(&self, release: &Release) -> u64 {
        self.0.get(&key(release)).copied().unwrap_or(0)
    }

    fn record(&mut self, release: &Release) {
        self.0.insert(key(release), release.seq);
    }
}

fn key(release: &Release) -> String {
    match &release.target {
        Target::Group(group) => format!("group:{group}"),
        Target::Host(_) => "pin".into(),
    }
}
