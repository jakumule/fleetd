//! Flake sources: store paths named by narHash, carried between hosts as NARs.
//!
//! A source is the flake as Nix copies it to the store, so the CLI never
//! writes to the repo: tracked files for a git checkout, every file otherwise.
//! A source is content-addressed, so any user can add it to the store and
//! every host ends up with the same store path.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, ensure};
use serde::Deserialize;
use tokio::io::{AsyncWrite, AsyncWriteExt};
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

/// Flake reference to the source at `path`; Nix refuses it unless its
/// content matches `hash`.
pub fn flake_ref(path: &Path, hash: &str) -> String {
    let hash = hash
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    format!("path:{}?narHash={hash}", path.display())
}

/// The base64 digest of `hash`.
pub fn digest(hash: &str) -> &str {
    hash.strip_prefix("sha256-").unwrap_or(hash)
}

/// Short form shown to users and accepted as a prefix.
pub fn short(hash: &str) -> &str {
    let digest = digest(hash);
    &digest[..digest.len().min(8)]
}

/// Whether `hash` starts with the short form `prefix`.
pub fn matches(hash: &str, prefix: &str) -> bool {
    digest(hash).starts_with(prefix)
}

/// Whether `hash` is an SRI sha256 hash, safe in paths and flake references.
pub fn is_nar_hash(hash: &str) -> bool {
    hash.strip_prefix("sha256-").is_some_and(|digest| {
        digest.len() == 44
            && digest.ends_with('=')
            && digest[..43]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    })
}

/// File name for `hash`, which [`from_file_name`] reverses.
pub fn file_name(hash: &str) -> String {
    digest(hash).replace('/', "_").replace('+', "-")
}

/// The hash a file name stands for, if it is one.
pub fn from_file_name(name: &str) -> Option<String> {
    let hash = format!("sha256-{}", name.replace('_', "/").replace('-', "+"));
    is_nar_hash(&hash).then_some(hash)
}

/// Store path of the source `hash`, whether present or not: a source is
/// content-addressed under the name `source`.
pub async fn store_path(hash: &str) -> anyhow::Result<PathBuf> {
    let path = cmd::run(Command::new("nix-store").args([
        "--print-fixed-path",
        "--recursive",
        "sha256",
        hash,
        "source",
    ]))
    .await?;
    Ok(path.into())
}

/// narHash of the store path `path`.
pub async fn hash(path: &Path) -> anyhow::Result<String> {
    let out = cmd::run(Command::new("nix").args(["path-info", "--json"]).arg(path)).await?;
    nar_hash(&out).context("no narHash in nix path-info")
}

/// narHash in `nix path-info --json` output: a list of infos for Lix, a map
/// by path for `CppNix`.
fn nar_hash(json: &str) -> Option<String> {
    let info = match serde_json::from_str(json).ok()? {
        serde_json::Value::Array(infos) => infos.into_iter().next(),
        serde_json::Value::Object(infos) => infos.into_iter().next().map(|(_, info)| info),
        _ => None,
    }?;
    Some(info["narHash"].as_str()?.to_owned())
}

/// narHash of the NAR file `nar`: the sha256 of its bytes.
pub async fn hash_nar(nar: &Path) -> anyhow::Result<String> {
    cmd::run(
        Command::new("nix")
            .args(["hash", "file", "--sri", "--type", "sha256"])
            .arg(nar),
    )
    .await
}

/// Writes the NAR of the store path `path` to `w`.
pub async fn dump(path: &Path, w: &mut (impl AsyncWrite + Unpin)) -> anyhow::Result<()> {
    let mut child = Command::new("nix")
        .args(["nar", "dump-path"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut nar = child.stdout.take().context("nix stdout")?;
    tokio::io::copy(&mut nar, w).await?;
    w.flush().await?;
    let status = child.wait().await?;
    ensure!(status.success(), "nix nar dump-path: {status}");
    Ok(())
}

/// Adds the NAR at `nar` to the store as a source, unpacking it at `dir`
/// on the way, and returns its store path.
pub async fn import(nar: &Path, dir: &Path) -> anyhow::Result<PathBuf> {
    let added = async {
        let file = std::fs::File::open(nar)?;
        let status = Command::new("nix-store")
            .arg("--restore")
            .arg(dir)
            .stdin(file)
            .status()
            .await?;
        ensure!(status.success(), "nix-store --restore: {status}");
        cmd::run(
            Command::new("nix")
                .args(["store", "add-path", "--name", "source"])
                .arg(dir),
        )
        .await
    };
    let added = added.await;
    if dir.exists() {
        std::fs::remove_dir_all(dir)?;
    }
    Ok(added?.into())
}

/// Keeps the store path `path` alive with an indirect GC root at `link`,
/// replacing any previous one.
pub async fn root(path: &Path, link: &Path) -> anyhow::Result<()> {
    cmd::run(
        Command::new("nix-store")
            .arg("--add-root")
            .arg(link)
            .arg("--realise")
            .arg(path),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_info_of_lix_and_cppnix() {
        let lix = r#"[{"path":"/nix/store/a-source","narHash":"sha256-X"}]"#;
        let cppnix = r#"{"/nix/store/a-source":{"narHash":"sha256-X"}}"#;
        assert_eq!(nar_hash(lix).as_deref(), Some("sha256-X"));
        assert_eq!(nar_hash(cppnix).as_deref(), Some("sha256-X"));
        assert_eq!(nar_hash("[]"), None);
    }

    #[test]
    fn names_and_prefixes() {
        let hash = "sha256-DHN6+e/ynTabqlx9=";
        assert_eq!(short(hash), "DHN6+e/y");
        assert!(matches(hash, "DHN6"));
        assert!(!matches(hash, "XHN6"));
        assert_eq!(file_name(hash), "DHN6-e_ynTabqlx9=");
        let full = format!("sha256-{}=", "A+/".repeat(14) + "A");
        assert_eq!(from_file_name(&file_name(&full)).unwrap(), full);
        // Nix's temporary links while replacing a root.
        assert!(from_file_name(".123_source").is_none());
        assert_eq!(
            flake_ref(Path::new("/s"), hash),
            "path:/s?narHash=sha256-DHN6%2Be%2FynTabqlx9%3D"
        );
    }
}
