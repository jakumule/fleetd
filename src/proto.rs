//! Requests to an agent and their framing.
//!
//! The same frames run over the control socket and over iroh streams: a
//! `u32` little-endian size, then the JSON message. A source or a store path
//! follows its reply as a blob: its NAR, up to the end of the stream.

use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::narinfo::{HashPart, NarInfo};
use crate::release::{Action, Signed};
use crate::state::Status;

/// Far above any legitimate message: bounds what a peer makes us allocate.
const MAX_FRAME: u32 = 4 << 20;

/// Bound of a source NAR.
const MAX_BLOB: u64 = 1 << 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Request {
    Status,
    /// From the CLI: an order for this host, unsigned.
    Act(Action),
    /// An order, signed: from the CLI, or relayed by a peer.
    Order(Signed),
    /// From the CLI: store a release and send it to its targets. `path` is
    /// the source in the local store, or `None` if the agent has it.
    Publish {
        release: Signed,
        path: Option<PathBuf>,
    },
    /// From the CLI: full narHash of a source short form, from a signed
    /// release kept by this host or a peer, fetched if needed.
    Resolve(String),
    /// From a peer: a release it published or relays.
    Offer(Signed),
    /// From a peer: the newest release of every group.
    Releases,
    /// From a peer: the kept releases whose source matches a short form.
    Release(String),
    /// From a peer: a source by narHash, sent as a blob.
    Source(String),
    /// From a peer: info on a store path of this host, with its signatures.
    NarInfo(HashPart),
    /// From a peer: a store path of this host, sent as a blob.
    Nar(HashPart),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Reply {
    Status(Box<Status>),
    /// The host a status was asked for could not be reached.
    Offline,
    Releases(Vec<Signed>),
    /// narHash of a source.
    Source(String),
    /// Info on a store path, if this host shares it in a form Nix accepts.
    NarInfo(Option<NarInfo>),
    /// The NAR of a source or store path follows.
    Nar,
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

/// Receives a blob, up to the end of the stream, into a new file at `path`.
pub async fn read_blob(r: &mut (impl AsyncRead + Unpin), path: &Path) -> anyhow::Result<()> {
    let mut file = tokio::fs::File::create(path).await?;
    let copied = tokio::io::copy(&mut r.take(MAX_BLOB + 1), &mut file).await?;
    ensure!(copied <= MAX_BLOB, "source too large");
    file.sync_all().await?;
    Ok(())
}
