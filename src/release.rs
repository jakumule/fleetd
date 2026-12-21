//! Releases: signed records naming a flake source and who runs it.
//!
//! The signature covers the exact payload bytes, made with `ssh-keygen -Y
//! sign` in the `fleetd` namespace, so it can never pass for a git commit
//! signature and the other way around. The source is named by its narHash,
//! which Nix checks when building it.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Stdio;

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::cmd;

const NAMESPACE: &str = "fleetd";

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

/// A release as signed: its payload and SSH signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    pub payload: String,
    pub signature: String,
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
    /// Signs `release` with `key`, through `program` (`ssh-keygen` or a
    /// drop-in such as 1Password's `op-ssh-sign`).
    pub async fn sign(release: &Release, key: &str, program: &str) -> anyhow::Result<Self> {
        let dir = tempfile::tempdir()?;
        let payload = serde_json::to_string(release)?;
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
                .args(["-Y", "sign", "-n", NAMESPACE, "-f"])
                .arg(&key_file)
                .arg(&payload_file),
        )
        .await
        .context("signing the release")?;
        let signature = std::fs::read_to_string(dir.path().join("payload.sig"))?;
        Ok(Self { payload, signature })
    }

    /// Checks the signature against `allowed_signers`.
    pub async fn verify(self, allowed_signers: &Path) -> anyhow::Result<Verified> {
        let dir = tempfile::tempdir()?;
        let sig_file = dir.path().join("sig");
        std::fs::write(&sig_file, &self.signature)?;
        let mut child = Command::new("ssh-keygen")
            .args(["-Y", "verify", "-n", NAMESPACE, "-I", PRINCIPAL, "-f"])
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
                "bad release signature: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let release: Release = serde_json::from_str(&self.payload)?;
        ensure!(
            is_nar_hash(&release.source),
            "unexpected source {:?}",
            release.source
        );
        Ok(Verified {
            release,
            signed: self,
        })
    }
}

/// Whether `hash` is an SRI sha256 hash, safe in paths and flake references.
fn is_nar_hash(hash: &str) -> bool {
    hash.strip_prefix("sha256-").is_some_and(|digest| {
        digest.len() == 44
            && digest.ends_with('=')
            && digest[..43]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    })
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
    }
}
