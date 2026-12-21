//! The agent's files in its state dir, which the root apply unit reads.
//!
//! ```text
//!  key                 iroh secret key
//!  state.json          Saved
//!  releases/<id>.json  releases handed to the apply unit
//!  sources/<hash>.nar  source NARs, checked against their narHash
//! ```

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, anyhow, bail, ensure};
use iroh::SecretKey;

use crate::release::Verified;
use crate::source;

/// How long an unreferenced source is kept: one resolved for a pin still
/// being signed, or sent with a pin its host has yet to fetch.
const GRACE: Duration = Duration::from_hours(7 * 24);

pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// The store at `dir`, as is.
    pub fn at(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
        }
    }

    /// The store at `dir`, creating its directories.
    pub fn create(dir: &Path) -> anyhow::Result<Self> {
        for sub in ["releases", "sources"] {
            std::fs::create_dir_all(dir.join(sub))?;
        }
        Ok(Self::at(dir))
    }

    /// The iroh secret key, generated on first use.
    pub fn key(&self) -> anyhow::Result<SecretKey> {
        let path = self.dir.join("key");
        match std::fs::read(&path) {
            Ok(bytes) => {
                let bytes: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| anyhow!("{} is not a 32-byte key", path.display()))?;
                Ok(SecretKey::from_bytes(&bytes))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = SecretKey::generate();
                write_atomic(&path, &key.to_bytes(), 0o600)?;
                Ok(key)
            }
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn state(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    pub fn release(&self, id: &str) -> PathBuf {
        self.dir.join("releases").join(format!("{id}.json"))
    }

    pub fn source(&self, hash: &str) -> PathBuf {
        self.dir.join("sources").join(source::file_name(hash))
    }

    /// Writes `release` for the apply unit.
    pub fn put_release(&self, release: &Verified) -> anyhow::Result<()> {
        let path = self.release(&release.release.id());
        write_atomic(&path, &serde_json::to_vec(&release.signed)?, 0o644)
    }

    /// A new file next to the sources, for one being received.
    pub fn incoming(&self) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        self.dir.join("sources").join(format!("incoming-{n}"))
    }

    /// Moves the NAR at `nar` in as the source `hash`, if it is one.
    pub async fn add_source(&self, nar: &Path, hash: &str) -> anyhow::Result<()> {
        let actual = source::hash(nar).await?;
        if actual != hash {
            std::fs::remove_file(nar)?;
            bail!("source hash mismatch: expected {hash}, got {actual}");
        }
        std::fs::rename(nar, self.source(hash))?;
        Ok(())
    }

    /// Full narHash of the one stored source matching `prefix`.
    pub fn find_source(&self, prefix: &str) -> anyhow::Result<Option<String>> {
        let mut found = self.sources()?.filter(|h| source::matches(h, prefix));
        let first = found.next();
        ensure!(found.next().is_none(), "{prefix} matches several sources");
        Ok(first)
    }

    /// Removes the sources not in `keep` and older than [`GRACE`], and the
    /// releases other than `keep_release`.
    pub fn prune(&self, keep: &[&str], keep_release: Option<&str>) -> anyhow::Result<()> {
        for hash in self.sources()? {
            let path = self.source(&hash);
            let age = std::fs::metadata(&path)?
                .modified()?
                .elapsed()
                .unwrap_or_default();
            if !keep.contains(&hash.as_str()) && age > GRACE {
                std::fs::remove_file(path)?;
            }
        }
        for entry in std::fs::read_dir(self.dir.join("releases"))? {
            let path = entry?.path();
            let id = path.file_stem().map(|s| s.to_string_lossy().into_owned());
            if id.as_deref() != keep_release {
                std::fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    fn sources(&self) -> anyhow::Result<impl Iterator<Item = String>> {
        let entries = std::fs::read_dir(self.dir.join("sources"))?;
        Ok(entries
            .filter_map(Result::ok)
            .filter_map(|e| source::from_file_name(&e.file_name().to_string_lossy())))
    }
}

/// Writes `bytes` with `mode` so a crash never leaves a truncated file.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(tmp, path)?;
    Ok(())
}
