//! The agent's files in its state dir, which the root apply unit reads.
//!
//! ```text
//!  key                 iroh secret key
//!  state.json          Saved
//!  releases/<id>.json  releases handed to the apply unit
//!  sources/<hash>      GC roots of the kept sources, linking to their store path
//!  tmp/                sources being received
//! ```

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, anyhow, ensure};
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

    /// The store at `dir`, creating its directories and emptying `tmp/`.
    pub fn create(dir: &Path) -> anyhow::Result<Self> {
        let tmp = dir.join("tmp");
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp)?;
        }
        for sub in ["releases", "sources", "tmp"] {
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

    /// GC root of the source `hash`.
    pub fn root(&self, hash: &str) -> PathBuf {
        self.dir.join("sources").join(source::file_name(hash))
    }

    /// Store path of the kept source `hash`.
    pub fn source(&self, hash: &str) -> Option<PathBuf> {
        std::fs::read_link(self.root(hash))
            .ok()
            .filter(|path| path.exists())
    }

    /// Writes `release` for the apply unit.
    pub fn put_release(&self, release: &Verified) -> anyhow::Result<()> {
        let path = self.release(&release.release.id());
        write_atomic(&path, &serde_json::to_vec(&release.signed)?, 0o644)
    }

    /// A new path for a source being received.
    pub fn tmp(&self) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        self.dir.join("tmp").join(n.to_string())
    }

    /// Keeps the store path `path` as the source `hash`, if it is one.
    pub async fn add_source(&self, path: &Path, hash: &str) -> anyhow::Result<()> {
        let actual = source::hash(path).await?;
        ensure!(actual == hash, "source is {actual}, not {hash}");
        source::root(path, &self.root(hash)).await
    }

    /// The one kept source matching `prefix`: its narHash and store path.
    pub fn find_source(&self, prefix: &str) -> anyhow::Result<Option<(String, PathBuf)>> {
        let mut found = self
            .sources()?
            .filter(|h| source::matches(h, prefix))
            .filter_map(|h| Some((h.clone(), self.source(&h)?)));
        let first = found.next();
        ensure!(found.next().is_none(), "{prefix} matches several sources");
        Ok(first)
    }

    /// Removes the sources not in `keep` and older than [`GRACE`], and the
    /// releases other than `keep_release`.
    pub fn prune(&self, keep: &[&str], keep_release: Option<&str>) -> anyhow::Result<()> {
        for hash in self.sources()? {
            let path = self.root(&hash);
            let age = std::fs::symlink_metadata(&path)?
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
