//! Binary cache on localhost for the nix-daemon, serving the peers' stores.
//!
//! ```text
//!  nix-daemon ──GET /<hash>.narinfo──> cache ──NarInfo──> peers not down, first hit
//!             ──GET /nar/<host>/<hash>.nar──> cache ──Nar──> host, streamed back
//! ```
//!
//! Infos carry the signatures the peer's store has (see `narinfo`); Nix checks
//! them and the NAR hash, so a peer cannot serve a path no trusted key signed
//! unless it is content-addressed. A lookup that could not ask every peer
//! fails instead of answering 404, which Nix would remember for an hour.
//!
//! Only root, as which the nix-daemon substitutes, may connect: other local
//! users would read the peers' stores, unsigned paths included. They can
//! still have the nix-daemon substitute signed ones.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::stream::{FuturesUnordered, StreamExt, TryStreamExt};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::{Method, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio_util::io::ReaderStream;

use crate::narinfo::{HashPart, NarInfo, STORE_DIR};
use crate::net::{Net, Offline};
use crate::proto::{Reply, Request};

type Body = BoxBody<Bytes, std::io::Error>;

/// Peers are asked after cache.nixos.org, whose priority is 40: only for
/// paths it lacks, such as local builds.
const CACHE_INFO: &str = "WantMassQuery: 1\nPriority: 50\n";

/// How long an offline peer is left out of lookups.
const DOWN: Duration = Duration::from_secs(30);

/// Size of the frames a NAR is streamed in.
const FRAME: usize = 256 * 1024;

struct Cache {
    net: Arc<Net>,
    host: String,
    /// Peers found offline, and when.
    down: Mutex<BTreeMap<String, Instant>>,
}

/// What a peer said about a store path.
enum Lookup {
    Hit(NarInfo),
    Miss,
    /// Unreachable or failing: the path may still be there.
    Unknown,
}

/// Answers the nix-daemon on `127.0.0.1:port`.
pub async fn serve(port: u16, net: Arc<Net>, host: String) -> anyhow::Result<()> {
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let listener = TcpListener::bind(addr).await?;
    let cache = Arc::new(Cache {
        net,
        host,
        down: Mutex::default(),
    });
    loop {
        let (stream, client) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // Such as running out of file descriptors: wait for some.
                tracing::warn!("cache: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let cache = cache.clone();
        tokio::spawn(async move {
            let SocketAddr::V4(client) = client else {
                return;
            };
            match owner(client, addr).await {
                Ok(Some(0)) => {}
                owner => {
                    tracing::info!("cache: refused {client}, owned by {owner:?}");
                    return;
                }
            }
            let service = hyper::service::service_fn(|request| {
                let cache = cache.clone();
                async move { Ok::<_, Infallible>(cache.answer(&request).await) }
            });
            let served = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
            if let Err(e) = served {
                tracing::debug!("cache connection: {e:#}");
            }
        });
    }
}

impl Cache {
    async fn answer(&self, request: &hyper::Request<Incoming>) -> Response<Body> {
        if !matches!(*request.method(), Method::GET | Method::HEAD) {
            return status(StatusCode::METHOD_NOT_ALLOWED);
        }
        let path = request.uri().path();
        let found = if path == "/nix-cache-info" {
            Ok(Some(typed(
                format!("StoreDir: {STORE_DIR}\n{CACHE_INFO}"),
                "text/x-nix-cache-info",
            )))
        } else if let Some(hash) = path
            .strip_prefix('/')
            .and_then(|p| p.strip_suffix(".narinfo"))
        {
            self.nar_info(hash).await
        } else if let Some(nar) = path
            .strip_prefix("/nar/")
            .and_then(|p| p.strip_suffix(".nar"))
        {
            self.nar(nar).await
        } else {
            Ok(None)
        };
        match found {
            Ok(Some(response)) => response,
            Ok(None) => status(StatusCode::NOT_FOUND),
            Err(e) => {
                tracing::info!("{path}: {e:#}");
                status(StatusCode::GATEWAY_TIMEOUT)
            }
        }
    }

    /// The `.narinfo` of the store path `hash` from the first peer having it;
    /// an error if no peer has it but some could not tell.
    async fn nar_info(&self, hash: &str) -> anyhow::Result<Option<Response<Body>>> {
        let Ok(hash) = hash.parse::<HashPart>() else {
            return Ok(None);
        };
        let (peers, mut complete) = self.peers();
        let request = Request::NarInfo(hash.clone());
        let mut asks: FuturesUnordered<_> = peers
            .into_iter()
            .map(|peer| {
                let request = &request;
                async move { (self.ask(&peer, request).await, peer) }
            })
            .collect();
        while let Some((answer, peer)) = asks.next().await {
            let info = match answer {
                Lookup::Hit(info) => info,
                Lookup::Miss => continue,
                Lookup::Unknown => {
                    complete = false;
                    continue;
                }
            };
            match info.render(&hash, &format!("nar/{peer}/{hash}.nar")) {
                Ok(narinfo) => return Ok(Some(typed(narinfo, "text/x-nix-narinfo"))),
                Err(e) => tracing::info!("info on {hash} from {peer}: {e:#}"),
            }
        }
        anyhow::ensure!(complete, "some peers could not tell about {hash}");
        Ok(None)
    }

    async fn ask(&self, peer: &str, request: &Request) -> Lookup {
        match self.net.send(peer, request).await {
            Ok(Reply::NarInfo(Some(info))) => Lookup::Hit(info),
            Ok(Reply::NarInfo(None)) => Lookup::Miss,
            Ok(_) => {
                tracing::warn!("{peer}: unexpected reply");
                Lookup::Unknown
            }
            Err(e) => {
                if e.is::<Offline>() {
                    self.lock().insert(peer.to_owned(), Instant::now());
                }
                tracing::debug!("{peer}: {e:#}");
                Lookup::Unknown
            }
        }
    }

    /// The NAR at `<host>/<hash>`, streamed from `host`.
    async fn nar(&self, nar: &str) -> anyhow::Result<Option<Response<Body>>> {
        let Some((host, Ok(hash))) = nar.split_once('/').map(|(h, p)| (h, p.parse())) else {
            return Ok(None);
        };
        if host == self.host || !self.net.is_peer(host) {
            return Ok(None);
        }
        let (Reply::Nar, blob) = self.net.exchange(host, &Request::Nar(hash)).await? else {
            anyhow::bail!("unexpected reply");
        };
        let frames = ReaderStream::with_capacity(blob, FRAME).map_ok(Frame::data);
        let mut response = Response::new(BodyExt::boxed(StreamBody::new(frames)));
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-nix-nar"),
        );
        Ok(Some(response))
    }

    /// Peers other than this host to ask, and whether none was left out for
    /// being found offline lately.
    fn peers(&self) -> (Vec<String>, bool) {
        let mut down = self.lock();
        down.retain(|_, since| since.elapsed() < DOWN);
        let others: Vec<_> = self.net.others(&self.host).collect();
        let up: Vec<_> = others
            .iter()
            .filter(|peer| !down.contains_key(**peer))
            .map(|peer| (*peer).to_owned())
            .collect();
        let complete = up.len() == others.len();
        (up, complete)
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Instant>> {
        self.down
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Uid owning the socket connected from `client` to `server` on this host.
async fn owner(client: SocketAddrV4, server: SocketAddrV4) -> std::io::Result<Option<u32>> {
    // `sl local_address rem_address st … uid`, addresses as `%08X:%04X` of
    // the address in network order read as a native integer; 01: established.
    let hex = |a: SocketAddrV4| {
        format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(a.ip().octets()),
            a.port()
        )
    };
    let (local, remote) = (hex(client), hex(server));
    let table = tokio::fs::read_to_string("/proc/net/tcp").await?;
    Ok(table.lines().skip(1).find_map(|line| {
        let mut fields = line.split_whitespace().skip(1);
        let ours = [local.as_str(), remote.as_str(), "01"]
            .into_iter()
            .all(|f| fields.next() == Some(f));
        ours.then(|| fields.nth(3)?.parse().ok()).flatten()
    }))
}

fn typed(body: String, content_type: &'static str) -> Response<Body> {
    let mut response = status(StatusCode::OK);
    *response.body_mut() = Full::new(Bytes::from(body)).map_err(|e| match e {}).boxed();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

fn status(code: StatusCode) -> Response<Body> {
    let mut response = Response::new(Full::default().map_err(|e| match e {}).boxed());
    *response.status_mut() = code;
    response
}
