//! Control socket: the CLI's way into its host's agent, which answers
//! requests for itself and relays some to peers.
//!
//! The socket is open to everyone; access is gated by its directory.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use anyhow::anyhow;
use tokio::net::{UnixListener, UnixStream};

use crate::agent::{Agent, Origin};
use crate::net::Offline;
use crate::proto::{self, Answer, Envelope, Reply, Request};

/// Answers the CLI until the listener fails.
pub async fn serve(path: &Path, agent: Arc<Agent>) -> anyhow::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    loop {
        let (mut stream, _) = listener.accept().await?;
        let agent = agent.clone();
        tokio::spawn(async move {
            let served = async {
                let Envelope { host, request } = proto::read(&mut stream).await?;
                let answer = if host == agent.cfg.host {
                    agent.handle(request, &Origin::Local).await
                } else {
                    relay(&agent, &host, &request).await
                };
                proto::write(&mut stream, &answer).await
            };
            if let Err(e) = served.await {
                tracing::debug!("control connection: {e:#}");
            }
        });
    }
}

/// Relays to `host` the requests about its own state.
async fn relay(agent: &Agent, host: &str, request: &Request) -> Answer {
    match request {
        Request::Status | Request::SetPaused(_) | Request::Unpin => {
            match agent.net.send(host, request).await {
                Ok(reply) => Ok(reply),
                // Being offline is a state, but a change it misses failed.
                Err(e) if e.is::<Offline>() && matches!(request, Request::Status) => {
                    Ok(Reply::Offline)
                }
                Err(e) => Err(format!("{e:#}")),
            }
        }
        _ => Err(format!("{request:?} is for this host's agent only")),
    }
}

/// Sends `request` for `host` through the agent listening on `path`.
pub async fn send(path: &Path, host: &str, request: Request) -> anyhow::Result<Reply> {
    let mut stream = UnixStream::connect(path)
        .await
        .map_err(|e| anyhow!("connecting to the agent at {}: {e}", path.display()))?;
    let envelope = Envelope {
        host: host.to_owned(),
        request,
    };
    proto::write(&mut stream, &envelope).await?;
    let answer: Answer = proto::read(&mut stream).await?;
    answer.map_err(anyhow::Error::msg)
}
