//! Agent-to-agent requests over iroh.
//!
//! Each agent has an ed25519 key in its state dir; its public half, the
//! endpoint id, is declared for every peer in the NixOS config. Connections
//! from any other id are closed before reading a request. Peers are found
//! through n0's discovery and relays.
//!
//! Each request opens a connection and one stream: the request, then its
//! answer, then the blob of a source or store path.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, anyhow, ensure};
use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointId, RelayProtocolVersion, SecretKey};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::Semaphore;

use crate::agent::{Agent, Origin};
use crate::narinfo;
use crate::proto::{self, Answer, Reply, Request};

const ALPN: &[u8] = b"fleetd/1";

/// Budget of a request, from handshake to reply.
const TIMEOUT: Duration = Duration::from_secs(15);

/// Budget of reaching a peer, past which it counts as offline.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Budget of receiving a source.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(600);

/// How long a blob being sent may make no progress.
const STALL_TIMEOUT: Duration = Duration::from_secs(60);

/// Connections handshaking at once; more are dropped.
const MAX_HANDSHAKES: usize = 32;

/// A peer that could not be reached.
#[derive(Debug)]
pub struct Offline(pub String);

impl std::fmt::Display for Offline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} is offline", self.0)
    }
}

impl std::error::Error for Offline {}

/// A blob being received; its connection closes once dropped.
pub struct Blob {
    _conn: Connection,
    recv: RecvStream,
}

impl AsyncRead for Blob {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

pub struct Net {
    endpoint: Endpoint,
    /// Peers by host name.
    peers: BTreeMap<String, EndpointId>,
}

impl Net {
    pub async fn bind(key: SecretKey, peers: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        let peers = peers
            .iter()
            .map(|(host, id)| {
                let id = id
                    .parse()
                    .with_context(|| format!("endpoint id of {host}"))?;
                Ok((host.clone(), id))
            })
            .collect::<anyhow::Result<_>>()?;
        let endpoint = Endpoint::builder(presets::N0)
            .ca_tls_config(CaTlsConfig::system())
            .min_relay_protocol_version(RelayProtocolVersion::V3)
            .secret_key(key)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await?;
        Ok(Self { endpoint, peers })
    }

    fn host(&self, id: EndpointId) -> Option<&str> {
        self.peers
            .iter()
            .find_map(|(host, i)| (*i == id).then_some(host.as_str()))
    }

    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// Whether `host` is a peer.
    pub fn is_peer(&self, host: &str) -> bool {
        self.peers.contains_key(host)
    }

    /// Peers other than this host.
    pub fn others<'a>(&'a self, host: &'a str) -> impl Iterator<Item = &'a str> {
        self.peers
            .keys()
            .map(String::as_str)
            .filter(move |h| *h != host)
    }

    /// Sends `request` to the agent of `host`; an [`Offline`] error when it
    /// cannot be reached.
    pub async fn send(&self, host: &str, request: &Request) -> anyhow::Result<Reply> {
        Ok(self.exchange(host, request).await?.0)
    }

    /// Sends `request` to the agent of `host` and returns its reply, and the
    /// blob that may follow it; an [`Offline`] error when it cannot be reached.
    pub async fn exchange(&self, host: &str, request: &Request) -> anyhow::Result<(Reply, Blob)> {
        ensure!(self.peers.contains_key(host), "{host} is not a peer");
        let offline = || anyhow::Error::new(Offline(host.to_owned()));
        let answer = tokio::time::timeout(TIMEOUT, async {
            let (conn, mut send, mut recv) = self.open(host).await.map_err(|e| {
                tracing::debug!("{host}: {e:#}");
                offline()
            })?;
            proto::write(&mut send, request).await?;
            send.finish()?;
            let answer: Answer = proto::read(&mut recv).await?;
            anyhow::Ok((answer, Blob { _conn: conn, recv }))
        })
        .await
        .map_err(|_| offline())??;
        let (answer, blob) = answer;
        Ok((answer.map_err(anyhow::Error::msg)?, blob))
    }

    /// Fetches the source matching `prefix` from `host` into `nar`,
    /// returning the narHash `host` claims for it.
    pub async fn fetch(&self, host: &str, prefix: &str, nar: &Path) -> anyhow::Result<String> {
        let request = Request::Source(prefix.to_owned());
        let (Reply::Source(hash), mut blob) = self.exchange(host, &request).await? else {
            anyhow::bail!("unexpected reply");
        };
        tokio::time::timeout(TRANSFER_TIMEOUT, proto::read_blob(&mut blob, nar))
            .await
            .map_err(|_| anyhow!("{host} did not send the source in time"))??;
        Ok(hash)
    }

    async fn open(&self, host: &str) -> anyhow::Result<(Connection, SendStream, RecvStream)> {
        let id = *self
            .peers
            .get(host)
            .ok_or_else(|| anyhow!("{host} is not a peer"))?;
        let connected = tokio::time::timeout(CONNECT_TIMEOUT, async {
            let conn = self.endpoint.connect(id, ALPN).await?;
            let (send, recv) = conn.open_bi().await?;
            anyhow::Ok((conn, send, recv))
        });
        connected
            .await
            .map_err(|_| anyhow!("{host} not reached in time"))?
    }

    /// Answers peers' requests until the endpoint closes.
    pub async fn serve(self: Arc<Self>, agent: Arc<Agent>) {
        // Anyone can start a handshake before being identified.
        let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        while let Some(incoming) = self.endpoint.accept().await {
            let Ok(permit) = handshakes.clone().try_acquire_owned() else {
                incoming.ignore();
                continue;
            };
            let Ok(connecting) = incoming.accept() else {
                continue;
            };
            let agent = agent.clone();
            let net = self.clone();
            tokio::spawn(async move {
                let served = async {
                    let (conn, host, mut send, request) = tokio::time::timeout(TIMEOUT, async {
                        let conn = connecting.await?;
                        let id = conn.remote_id();
                        let Some(host) = net.host(id) else {
                            conn.close(1u32.into(), b"unknown peer");
                            anyhow::bail!("refused unknown peer {}", id.fmt_short());
                        };
                        let (send, mut recv) = conn.accept_bi().await?;
                        let request: Request = proto::read(&mut recv).await?;
                        Ok((conn, host.to_owned(), send, request))
                    })
                    .await
                    .map_err(|_| anyhow!("no request in time"))??;
                    drop(permit);
                    tracing::debug!("{host} requests {request:?}");
                    // Blobs have no total budget, only a stall timeout: a
                    // store path can take long to send.
                    match request {
                        Request::Source(prefix) => {
                            let blob = agent.source(&prefix).map(|(h, p)| (Reply::Source(h), p));
                            send_blob(&mut send, blob).await?;
                        }
                        Request::Nar(hash) => {
                            let blob = agent.nar(&hash).await.map(|p| (Reply::Nar, p));
                            send_blob(&mut send, blob).await?;
                        }
                        request => {
                            let origin = Origin::Peer(host);
                            proto::write(&mut send, &agent.handle(request, &origin).await).await?;
                        }
                    }
                    send.finish()?;
                    // The dialer closes once it has read the reply.
                    let _ = tokio::time::timeout(TIMEOUT, conn.closed()).await;
                    anyhow::Ok(())
                };
                if let Err(e) = served.await {
                    tracing::debug!("peer connection: {e:#}");
                }
            });
        }
    }
}

/// Answers a blob request: its reply, then the NAR of the store path `path`.
async fn send_blob(
    send: &mut SendStream,
    blob: anyhow::Result<(Reply, PathBuf)>,
) -> anyhow::Result<()> {
    match blob {
        Ok((reply, path)) => {
            proto::write(send, &Answer::Ok(reply)).await?;
            narinfo::dump(&path, send, STALL_TIMEOUT).await
        }
        Err(e) => proto::write(send, &Answer::Err(format!("{e:#}"))).await,
    }
}
