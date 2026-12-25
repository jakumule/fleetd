//! Signed records: releases, naming a flake source and who runs it, and
//! orders to pause, resume or unpin hosts.
//!
//! The signature covers the exact payload bytes, made with `ssh-keygen -Y
//! sign` in a namespace of each kind, `fleetd` for releases, so one can
//! never pass for another or for a git commit signature. The source is named
//! by its narHash, which Nix checks when building it.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Stdio;

use anyhow::{Context, bail, ensure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::{cmd, source};

/// Principal of every allowed signer.
pub const PRINCIPAL: &str = "fleetd";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    Group(String),
    Host(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub target: Target,
    /// Publish time in Unix milliseconds; the newest release wins.
    pub seq: u64,
    /// narHash of the flake source.
    pub source: String,
    /// Host it was published from.
    pub from: String,
}

/// A payload as signed: its JSON and SSH signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    pub payload: String,
    pub signature: String,
}

/// An order to `hosts`, signed by the CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Order {
    pub hosts: Vec<String>,
    /// Signing time in Unix milliseconds; a host takes only orders newer
    /// than the last.
    pub seq: u64,
    pub action: Action,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Pause,
    Resume,
    /// Back to the host's group.
    Unpin,
}

/// What can be signed.
pub trait Payload: Serialize + DeserializeOwned {
    const NAMESPACE: &str;
}

impl Payload for Release {
    const NAMESPACE: &str = "fleetd";
}

impl Payload for Order {
    const NAMESPACE: &str = "fleetd-order";
}

/// A signed release whose signature was checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verified {
    pub release: Release,
    pub signed: Signed,
}

impl Release {
    pub fn id(&self) -> String {
        format!("{:x}", self.seq)
    }
}

impl Signed {
    /// Signs `payload` with `key`, through `program` (`ssh-keygen` or a
    /// drop-in such as 1Password's `op-ssh-sign`).
    pub async fn sign<T: Payload>(payload: &T, key: &str, program: &str) -> anyhow::Result<Self> {
        let dir = tempfile::tempdir()?;
        let payload = serde_json::to_string(payload)?;
        let (key_file, payload_file) = (dir.path().join("key"), dir.path().join("payload"));
        // ssh-keygen refuses a private key others can read.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_file)?
            .write_all(format!("{key}\n").as_bytes())?;
        std::fs::write(&payload_file, &payload)?;
        cmd::run(
            Command::new(program)
                .args(["-Y", "sign", "-n", T::NAMESPACE, "-f"])
                .arg(&key_file)
                .arg(&payload_file),
        )
        .await
        .context("signing")?;
        let signature = std::fs::read_to_string(dir.path().join("payload.sig"))?;
        Ok(Self { payload, signature })
    }

    /// Checks the signature of a release against `allowed_signers`.
    pub async fn verify(self, allowed_signers: &Path) -> anyhow::Result<Verified> {
        let release: Release = self.open(allowed_signers).await?;
        ensure!(
            source::is_nar_hash(&release.source),
            "unexpected source {:?}",
            release.source
        );
        Ok(Verified {
            release,
            signed: self,
        })
    }

    /// The payload, once its signature is checked against `allowed_signers`.
    pub async fn open<T: Payload>(&self, allowed_signers: &Path) -> anyhow::Result<T> {
        let dir = tempfile::tempdir()?;
        let sig_file = dir.path().join("sig");
        std::fs::write(&sig_file, &self.signature)?;
        let mut child = Command::new("ssh-keygen")
            .args(["-Y", "verify", "-n", T::NAMESPACE, "-I", PRINCIPAL, "-f"])
            .arg(allowed_signers)
            .arg("-s")
            .arg(&sig_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().context("ssh-keygen stdin")?;
        stdin.write_all(self.payload.as_bytes()).await?;
        drop(stdin);
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            bail!(
                "bad signature: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(serde_json::from_str(&self.payload)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn signature_covers_the_payload() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        let status = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(status.success());
        let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
        let allowed = dir.path().join("allowed");
        std::fs::write(&allowed, format!("{PRINCIPAL} {public}")).unwrap();

        let release = Release {
            target: Target::Group("default".into()),
            seq: 1,
            source: format!("sha256-{}=", "A".repeat(43)),
            from: "h".into(),
        };
        let private = std::fs::read_to_string(&key).unwrap();
        let signed = Signed::sign(&release, private.trim(), "ssh-keygen")
            .await
            .unwrap();
        let verified = signed.clone().verify(&allowed).await.unwrap();
        assert_eq!(verified.release, release);

        let forged = Signed {
            payload: signed.payload.replace("default", "other"),
            ..signed
        };
        assert!(forged.verify(&allowed).await.is_err());

        let order = Order {
            hosts: vec!["h".into()],
            seq: 1,
            action: Action::Pause,
        };
        let signed = Signed::sign(&order, private.trim(), "ssh-keygen")
            .await
            .unwrap();
        assert_eq!(signed.open::<Order>(&allowed).await.unwrap(), order);
        assert!(signed.open::<Release>(&allowed).await.is_err());
    }
}
