//! The root apply unit: `fleet apply <instance>` in
//! `fleetd-apply@<instance>.service`, an instance being `<release id>-<attempt>`.
//!
//! It trusts nothing the agent wrote but the release's own signature:
//!
//! ```text
//!  releases/<id> ──verify──> signed by an allowed signer, for this host or group?
//!  sources/<hash> ──restore──> nix build path:…?narHash=<signed hash>
//!  activate: test, ping, switch|boot, or roll back
//!  outcome.json <── verdict, read by the agent
//! ```

use anyhow::{anyhow, ensure};

use crate::config::Config;
use crate::release::{Signed, Target};
use crate::state::{Outcome, Verdict, write_atomic};
use crate::store::Store;
use crate::{nixos, source};

/// Applies the release of `instance` and records the outcome.
pub async fn run(cfg: &Config, instance: &str) -> anyhow::Result<()> {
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
    write_atomic(
        &cfg.apply_dir.join("outcome.json"),
        &serde_json::to_vec(&outcome)?,
    )
}

async fn apply(cfg: &Config, id: &str) -> Result<(), (Verdict, anyhow::Error)> {
    let rejected = |e: anyhow::Error| (Verdict::Rejected, e);
    let failed = |e: anyhow::Error| (Verdict::Failed, e);
    let store = Store::open(&cfg.state_dir).map_err(failed)?;

    let signed: Signed = std::fs::read(store.release(id))
        .map_err(anyhow::Error::from)
        .and_then(|bytes| Ok(serde_json::from_slice(&bytes)?))
        .map_err(rejected)?;
    let release = signed
        .verify(&cfg.allowed_signers)
        .await
        .map_err(rejected)?
        .release;
    let check = || {
        ensure!(release.id() == id, "release is {}, not {id}", release.id());
        let ours = match &release.target {
            Target::Group(group) => *group == cfg.group,
            Target::Host(host) => *host == cfg.host,
        };
        ensure!(ours, "release targets {:?}", release.target);
        Ok(())
    };
    check().map_err(rejected)?;

    // Without connectivity now, a failed check after activation proves nothing.
    if !nixos::reachable(&cfg.connectivity_check, 10).await {
        return Err(failed(anyhow!("{} unreachable", cfg.connectivity_check)));
    }
    let dir = cfg.apply_dir.join("source");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| failed(e.into()))?;
    }
    source::restore(&store.source(&release.source), &dir)
        .await
        .map_err(failed)?;
    let flake = source::flake_ref(&dir, &release.source);
    let built = nixos::build(&flake, &cfg.host, Some(&cfg.apply_dir.join("result"))).await;
    std::fs::remove_dir_all(&dir).map_err(|e| failed(e.into()))?;
    nixos::activate(cfg, &built.map_err(failed)?).await
}
