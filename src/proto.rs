//! Requests to an agent and their framing.
//!
//! The same frames run over the control socket and over iroh streams: a
//! `u32` little-endian size, then the JSON message. A source follows its
//! reply as a blob: a `u64` little-endian size, then the NAR.

use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::release::Signed;
use crate::state::Status;

/// Far above any legitimate message: bounds what a peer makes us allocate.
const MAX_FRAME: u32 = 4 << 20;

/// Bound of a source NAR.
const MAX_BLOB: u64 = 1 << 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Request {
    Status,
    SetPaused(bool),
    /// Back to the host's group.
    Unpin,
    /// From the CLI: store a release and send it to its targets. `path` is
    /// the source in the local store, or `None` if the agent has it.
    Publish {
        release: Signed,
        path: Option<PathBuf>,
    },
    /// From the CLI: full narHash of a source short form, fetched from
    /// peers if needed.
    Resolve(String),
    /// From a peer: a release it published or relays.
    Offer(Signed),
    /// From a peer: the newest release of every group.
    Releases,
    /// From a peer: a source by short form, sent as a blob.
    Source(String),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Reply {
    Status(Box<Status>),
    Releases(Vec<Signed>),
    /// narHash of a source.
    Source(String),
}

/// What an agent answers to every request.
pub type Answer = Result<Reply, String>;

/// A request the CLI sends its host's agent, which relays it to `host`.
#[derive(Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub host: String,
    pub request: Request,
}

pub async fn write<T: Serialize>(w: &mut (impl AsyncWrite + Unpin), msg: &T) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(msg)?;
    let size = u32::try_from(bytes.len())?;
    ensure!(size <= MAX_FRAME, "message too large");
    w.write_all(&size.to_le_bytes()).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read<T: DeserializeOwned>(r: &mut (impl AsyncRead + Unpin)) -> anyhow::Result<T> {
    let mut size = [0; 4];
    r.read_exact(&mut size).await?;
    let size = u32::from_le_bytes(size);
    ensure!(size <= MAX_FRAME, "message too large");
    let mut bytes = vec![0; size as usize];
    r.read_exact(&mut bytes).await?;
    serde_json::from_slice(&bytes).context("decoding message")
}

/// Sends the file at `path` as a blob.
pub async fn write_blob(w: &mut (impl AsyncWrite + Unpin), path: &Path) -> anyhow::Result<()> {
    let mut file = tokio::fs::File::open(path).await?;
    let size = file.metadata().await?.len();
    w.write_all(&size.to_le_bytes()).await?;
    tokio::io::copy(&mut file, w).await?;
    w.flush().await?;
    Ok(())
}

/// Receives a blob into a new file at `path`.
pub async fn read_blob(r: &mut (impl AsyncRead + Unpin), path: &Path) -> anyhow::Result<()> {
    let mut size = [0; 8];
    r.read_exact(&mut size).await?;
    let size = u64::from_le_bytes(size);
    ensure!(size <= MAX_BLOB, "source too large");
    let mut file = tokio::fs::File::create(path).await?;
    let copied = tokio::io::copy(&mut r.take(size), &mut file).await?;
    ensure!(copied == size, "source truncated");
    file.sync_all().await?;
    Ok(())
}
