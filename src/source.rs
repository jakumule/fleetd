//! Flake sources: named by narHash, carried as NARs.
//!
//! A source is the flake as Nix copies it to the store, so the CLI never
//! writes to the repo: tracked files for a git checkout, every file otherwise.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, ensure};
use serde::Deserialize;
use tokio::process::Command;

use crate::cmd;

/// A flake source in the local store.
pub struct Source {
    pub path: PathBuf,
    pub hash: String,
}

/// Copies the flake at `flake` to the store without touching its lock file.
pub async fn inspect(flake: &str) -> anyhow::Result<Source> {
    #[derive(Deserialize)]
    struct Metadata {
        path: PathBuf,
        locked: Locked,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Locked {
        nar_hash: String,
    }
    let out = cmd::run(Command::new("nix").args([
        "flake",
        "metadata",
        "--json",
        "--no-write-lock-file",
        flake,
    ]))
    .await?;
    let metadata: Metadata = serde_json::from_str(&out)?;
    Ok(Source {
        path: metadata.path,
        hash: metadata.locked.nar_hash,
    })
}

/// Flake reference to the source restored at `dir`; Nix refuses it unless
/// its content matches `hash`.
pub fn flake_ref(dir: &Path, hash: &str) -> String {
    let hash = hash
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    format!("path:{}?narHash={hash}", dir.display())
}

/// Short form shown to users and accepted as a prefix.
pub fn short(hash: &str) -> &str {
    let hash = hash.strip_prefix("sha256-").unwrap_or(hash);
    &hash[..hash.len().min(8)]
}

/// Whether `hash` starts with the short form `prefix`.
pub fn matches(hash: &str, prefix: &str) -> bool {
    hash.strip_prefix("sha256-")
        .unwrap_or(hash)
        .starts_with(prefix)
}

/// File name of the NAR of `hash`, which [`from_file_name`] reverses.
pub fn file_name(hash: &str) -> String {
    let digest = hash.strip_prefix("sha256-").unwrap_or(hash);
    format!("{}.nar", digest.replace('/', "_").replace('+', "-"))
}

pub fn from_file_name(name: &str) -> Option<String> {
    let digest = name.strip_suffix(".nar")?;
    Some(format!(
        "sha256-{}",
        digest.replace('_', "/").replace('-', "+")
    ))
}

/// Writes the NAR of the store path `path` to `nar`.
pub async fn dump(path: &Path, nar: &Path) -> anyhow::Result<()> {
    let file = std::fs::File::create(nar)?;
    let status = Command::new("nix")
        .args(["nar", "dump-path"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(file)
        .status()
        .await?;
    ensure!(
        status.success(),
        "nix nar dump-path {}: {status}",
        path.display()
    );
    Ok(())
}

/// narHash of the NAR file `nar`.
pub async fn hash(nar: &Path) -> anyhow::Result<String> {
    cmd::run(
        Command::new("nix")
            .args(["hash", "file", "--sri", "--type", "sha256"])
            .arg(nar),
    )
    .await
}

/// Unpacks the NAR file `nar` to `dir`, which must not exist.
pub async fn restore(nar: &Path, dir: &Path) -> anyhow::Result<()> {
    let file = std::fs::File::open(nar).with_context(|| format!("opening {}", nar.display()))?;
    let status = Command::new("nix-store")
        .arg("--restore")
        .arg(dir)
        .stdin(file)
        .status()
        .await?;
    ensure!(status.success(), "nix-store --restore: {status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_prefixes() {
        let hash = "sha256-DHN6+e/ynTabqlx9=";
        assert_eq!(short(hash), "DHN6+e/y");
        assert!(matches(hash, "DHN6"));
        assert!(!matches(hash, "XHN6"));
        assert_eq!(file_name(hash), "DHN6-e_ynTabqlx9=.nar");
        assert_eq!(from_file_name(&file_name(hash)).unwrap(), hash);
        assert_eq!(
            flake_ref(Path::new("/s"), hash),
            "path:/s?narHash=sha256-DHN6%2Be%2FynTabqlx9%3D"
        );
    }
}
