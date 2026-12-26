//! Reading a host's NixOS configuration, building its system and activating
//! it with a rollback.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use std::os::fd::AsFd;

use anyhow::{Context, anyhow, ensure};
use tokio::process::Command;

use crate::cmd;
use crate::config::{Config, Mode};
use crate::state::Verdict;

const PROFILE: &str = "/nix/var/nix/profiles/system";

/// The running system.
pub fn current_system() -> anyhow::Result<PathBuf> {
    Ok(std::fs::canonicalize("/run/current-system")?)
}

/// Whether `host` answers a ping within `secs`.
pub async fn reachable(host: &str, secs: u32) -> bool {
    Command::new("ping")
        .args(["-c1", &format!("-w{secs}"), host])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

/// Builds the system of `host` from the flake `flake`, kept alive by a GC
/// root at `out_link`, if any.
pub async fn build(flake: &str, host: &str, out_link: Option<&Path>) -> anyhow::Result<PathBuf> {
    let mut nix = Command::new("nix");
    nix.args(["build", "--print-out-paths", "--no-update-lock-file"]);
    match out_link {
        Some(link) => nix.arg("--out-link").arg(link),
        None => nix.arg("--no-link"),
    };
    nix.arg(toplevel(flake, host));
    Ok(cmd::run(&mut nix).await?.into())
}

/// Builds the system of `host` from the flake `flake` in the terminal,
/// through nix-output-monitor when it is on the `PATH`.
pub async fn build_shown(flake: &str, host: &str) -> anyhow::Result<()> {
    let mut nix = Command::new("nix");
    nix.args(["build", "--no-link", "--no-update-lock-file"])
        .arg(toplevel(flake, host))
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let status = if on_path("nom") {
        let mut nix = nix
            .args(["--log-format", "internal-json", "-v"])
            .stderr(Stdio::piped())
            .spawn()?;
        let log = nix.stderr.take().context("nix stderr")?.into_owned_fd()?;
        // nom draws on stdout; keep stdout for the status table.
        let nom = Command::new("nom")
            .arg("--json")
            .stdin(log)
            .stdout(std::io::stderr().as_fd().try_clone_to_owned()?)
            .status();
        let (status, _) = tokio::join!(nix.wait(), nom);
        status?
    } else {
        nix.status().await?
    };
    ensure!(status.success(), "building {host} failed");
    Ok(())
}

/// Whether `program` is in a directory of the `PATH`.
fn on_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(program).is_file()))
}

/// Evaluates the system of `host` from the flake `flake`, without building it.
pub async fn evaluate(flake: &str, host: &str) -> anyhow::Result<()> {
    eval(&format!("{}.drvPath", toplevel(flake, host))).await?;
    Ok(())
}

/// The group `host` follows in the flake `flake`.
pub async fn group(flake: &str, host: &str) -> anyhow::Result<String> {
    eval(&option(flake, host, "services.fleetd.group")).await
}

async fn eval(attr: &str) -> anyhow::Result<String> {
    cmd::run(
        Command::new("nix")
            .args(["eval", "--raw", "--no-update-lock-file"])
            .arg(attr),
    )
    .await
}

fn toplevel(flake: &str, host: &str) -> String {
    option(flake, host, "system.build.toplevel")
}

/// The flake attribute of `host`'s NixOS option `path`.
fn option(flake: &str, host: &str, path: &str) -> String {
    format!("{flake}#nixosConfigurations.{host}.config.{path}")
}

/// Activates `system`, keeping it only if `connectivity_check` still answers.
///
/// A `system` already running skips the trial, not the final `mode` step,
/// which an earlier attempt may have failed.
pub async fn activate(cfg: &Config, system: &Path) -> Result<(), (Verdict, anyhow::Error)> {
    let failed = |e: anyhow::Error| (Verdict::Failed, e);
    let previous = current_system().map_err(failed)?;
    if system != previous {
        if let Err(e) = switch(system, "test").await {
            rollback(&previous).await;
            return Err(failed(e));
        }
        if !reachable(&cfg.connectivity_check, 30).await {
            rollback(&previous).await;
            let e = anyhow!("{} unreachable after activation", cfg.connectivity_check);
            return Err((Verdict::Rejected, e));
        }
    }

    cmd::run(
        Command::new("nix-env")
            .args(["--profile", PROFILE, "--set"])
            .arg(system),
    )
    .await
    .map_err(failed)?;
    let action = match cfg.mode {
        Mode::Switch => "switch",
        Mode::Boot => "boot",
    };
    switch(system, action).await.map_err(failed)
}

async fn rollback(previous: &Path) {
    tracing::warn!("rolling back to {}", previous.display());
    if let Err(e) = switch(previous, "test").await {
        tracing::error!("rollback failed: {e:#}");
    }
}

async fn switch(system: &Path, action: &str) -> anyhow::Result<()> {
    cmd::run(Command::new(system.join("bin/switch-to-configuration")).arg(action)).await?;
    Ok(())
}
