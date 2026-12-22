//! Agent-to-agent requests over iroh.
//!
//! Each agent has an ed25519 key in its state dir; its public half, the
//! endpoint id, is declared for every peer in the NixOS config. Connections
//! from any other id are closed before reading a request. Peers are found
//! through n0's discovery and relays.
//!
//! Each request opens a connection and one stream: the request, then its
//! answer, then the blob of a source.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow, ensure};
use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointId, RelayProtocolVersion, SecretKey};
use tokio::sync::Semaphore;

use crate::agent::{Agent, Origin};
use crate::proto::{self, Answer, Reply, Request};
use crate::source;

const ALPN: &[u8] = b"fleetd/1";

/// Budget of a request, from handshake to reply.
const TIMEOUT: Duration = Duration::from_secs(15);

/// Budget of reaching a peer, past which it counts as offline.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Budget of a source transfer.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(600);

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
            conn.close(0u32.into(), b"done");
            anyhow::Ok(answer)
        })
        .await
        .map_err(|_| offline())??;
        answer.map_err(anyhow::Error::msg)
    }

    /// Fetches the source matching `prefix` from `host` into `nar`,
    /// returning the narHash `host` claims for it.
    pub async fn fetch(&self, host: &str, prefix: &str, nar: &Path) -> anyhow::Result<String> {
        let (conn, hash, mut recv) = tokio::time::timeout(TIMEOUT, async {
            let (conn, mut send, mut recv) = self.open(host).await?;
            proto::write(&mut send, &Request::Source(prefix.to_owned())).await?;
            send.finish()?;
            let answer: Answer = proto::read(&mut recv).await?;
            let Reply::Source(hash) = answer.map_err(anyhow::Error::msg)? else {
                anyhow::bail!("unexpected reply");
            };
            Ok((conn, hash, recv))
        })
        .await
        .map_err(|_| anyhow!("{host} did not answer"))??;
        tokio::time::timeout(TRANSFER_TIMEOUT, proto::read_blob(&mut recv, nar))
            .await
            .map_err(|_| anyhow!("{host} did not send the source in time"))??;
        conn.close(0u32.into(), b"done");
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
                let served = tokio::time::timeout(TRANSFER_TIMEOUT, async {
                    let conn = tokio::time::timeout(TIMEOUT, connecting).await??;
                    let id = conn.remote_id();
                    let Some(host) = net.host(id) else {
                        conn.close(1u32.into(), b"unknown peer");
                        anyhow::bail!("refused unknown peer {}", id.fmt_short());
                    };
                    drop(permit);
                    let (mut send, mut recv) = conn.accept_bi().await?;
                    let request: Request = proto::read(&mut recv).await?;
                    tracing::debug!("{host} requests {request:?}");
                    if let Request::Source(prefix) = request {
                        match agent.source(&prefix) {
                            Ok((hash, path)) => {
                                proto::write(&mut send, &Answer::Ok(Reply::Source(hash))).await?;
                                source::dump(&path, &mut send).await?;
                            }
                            Err(e) => {
                                proto::write(&mut send, &Answer::Err(format!("{e:#}"))).await?;
                            }
                        }
                    } else {
                        let origin = Origin::Peer(host.to_owned());
                        proto::write(&mut send, &agent.handle(request, &origin).await).await?;
                    }
                    send.finish()?;
                    // The dialer closes once it has read the reply.
                    conn.closed().await;
                    Ok(())
                });
                match served.await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::debug!("peer connection: {e:#}"),
                    Err(_) => tracing::debug!("peer connection timed out"),
                }
            });
        }
    }
}
