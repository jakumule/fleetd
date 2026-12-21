//! The agent of a host: keeps releases, syncs them with peers, and has the
//! root apply unit run the one this host should.
//!
//! ```text
//!  fleet deploy/pin ──Publish──> agent ──Offer──> peers (group: all, pin: its host)
//!
//!  every `interval`, or when woken by a request:
//!    sync: newest group releases from every peer
//!    fetch the sources of kept releases from peers
//!    desired = pin, else this host's group release
//!    paused, running, rejected, or failed within `retry`? ──yes──> idle
//!    start fleetd-apply@<id>-<attempt>, wait for its outcome
//! ```
//!
//! The agent is unprivileged: it only ever asks systemd to start the apply
//! unit, which checks the release on its own.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{anyhow, ensure};
use futures::future::join_all;
use tokio::process::Command;
use tokio::sync::Notify;

use crate::config::Config;
use crate::net::Net;
use crate::proto::{Answer, Reply, Request};
use crate::release::{Signed, Target, Verified};
use crate::state::{self, Failure, Outcome, Phase, Saved, Status, Verdict};
use crate::store::Store;
use crate::{cmd, control, source};

/// Delay between checks of a running apply unit.
const POLL: Duration = Duration::from_secs(2);

/// Where a request comes from.
pub enum Origin {
    /// The CLI, through the control socket.
    Local,
    Peer(String),
}

pub struct Agent {
    pub cfg: Config,
    pub net: Arc<Net>,
    store: Store,
    inner: Mutex<Inner>,
    wake: Notify,
}

struct Inner {
    saved: Saved,
    phase: Phase,
}

/// Serves requests and applies releases.
pub async fn run(cfg: Config) -> anyhow::Result<()> {
    let store = Store::open(&cfg.state_dir)?;
    let saved = Saved::load(&store.state())?;
    let net = Arc::new(Net::bind(&cfg).await?);
    let agent = Arc::new(Agent {
        cfg,
        net: net.clone(),
        store,
        inner: Mutex::new(Inner {
            saved,
            phase: Phase::Idle,
        }),
        wake: Notify::new(),
    });

    let socket = agent.cfg.socket.clone();
    tokio::select! {
        res = control::serve(&socket, agent.clone()) => res,
        () = net.serve(agent.clone()) => Err(anyhow!("iroh endpoint closed")),
        res = agent.run_loop() => res,
    }
}

impl Agent {
    pub async fn handle(&self, request: Request, origin: &Origin) -> Answer {
        let done = match (request, origin) {
            (Request::Status, _) => Ok(()),
            (Request::SetPaused(paused), _) => self.save(|s| s.paused = paused),
            (Request::Unpin, _) => self.save(|s| s.pin = None),
            (Request::Publish { release, path }, Origin::Local) => {
                self.publish(release, path).await
            }
            (Request::Resolve(prefix), Origin::Local) => {
                return self.resolve(&prefix).await.map(Reply::Source).map_err(text);
            }
            (Request::Offer(signed), Origin::Peer(host)) => {
                tracing::debug!("{host} offers a release");
                self.offer(signed).await
            }
            (Request::Releases, Origin::Peer(_)) => return Ok(Reply::Releases(self.releases())),
            (request, _) => Err(anyhow!("{request:?} not accepted from here")),
        };
        self.wake.notify_one();
        done.map(|()| Reply::Status(Box::new(self.status())))
            .map_err(text)
    }

    pub fn status(&self) -> Status {
        let inner = self.lock();
        let saved = &inner.saved;
        let release = |v: &Option<Verified>| v.as_ref().map(|v| v.release.clone());
        Status {
            host: self.cfg.host.clone(),
            endpoint: self.net.id().to_string(),
            group: self.cfg.group.clone(),
            paused: saved.paused,
            pinned: saved.pin.is_some(),
            desired: saved.desired(&self.cfg.group).map(|v| v.release.clone()),
            running: release(&saved.running),
            previous: release(&saved.previous),
            failure: saved.failure.clone(),
            phase: inner.phase.clone(),
        }
    }

    /// The source matching `prefix`, to send to a peer.
    pub fn source(&self, prefix: &str) -> anyhow::Result<(String, PathBuf)> {
        let hash = self
            .store
            .find_source(prefix)?
            .ok_or_else(|| anyhow!("no source {prefix}"))?;
        let path = self.store.source(&hash);
        Ok((hash, path))
    }

    /// Keeps a release from the CLI and sends it to its targets.
    async fn publish(&self, signed: Signed, path: Option<PathBuf>) -> anyhow::Result<()> {
        let release = signed.verify(&self.cfg.allowed_signers).await?;
        let hash = &release.release.source;
        match path {
            Some(path) => {
                let nar = self.store.incoming();
                source::dump(&path, &nar).await?;
                self.store.add_source(&nar, hash).await?;
            }
            None => ensure!(
                self.store.source(hash).exists(),
                "no source {}",
                source::short(hash)
            ),
        }
        let offer = Request::Offer(release.signed.clone());
        match release.release.target.clone() {
            Target::Host(host) if host != self.cfg.host => {
                self.net.send(&host, &offer).await?;
            }
            Target::Host(_) => self.accept(release)?,
            Target::Group(_) => {
                self.accept(release)?;
                // Peers missing it now catch up on their next sync.
                let sends = self.net.others(&self.cfg.host).map(|peer| {
                    let offer = &offer;
                    async move {
                        if let Err(e) = self.net.send(peer, offer).await {
                            tracing::info!("{peer} will catch up: {e:#}");
                        }
                    }
                });
                join_all(sends).await;
            }
        }
        Ok(())
    }

    /// Keeps a release from a peer; its source is fetched by the loop.
    async fn offer(&self, signed: Signed) -> anyhow::Result<()> {
        let known = {
            let inner = self.lock();
            let saved = &inner.saved;
            let mut kept = saved.groups.values().chain(&saved.pin);
            kept.any(|v| v.signed == signed)
        };
        if !known {
            self.accept(signed.verify(&self.cfg.allowed_signers).await?)?;
        }
        Ok(())
    }

    /// Keeps `release` if it is the newest for its group, or for this host.
    fn accept(&self, release: Verified) -> anyhow::Result<()> {
        let seq = release.release.seq;
        let newer = |kept: Option<&Verified>| kept.is_none_or(|k| k.release.seq < seq);
        self.save(|saved| match release.release.target.clone() {
            Target::Group(group) => {
                if newer(saved.groups.get(&group)) {
                    saved.groups.insert(group, release);
                }
            }
            Target::Host(host) => {
                if host == self.cfg.host && newer(saved.pin.as_ref()) {
                    saved.pin = Some(release);
                }
            }
        })
    }

    /// Full narHash of the source matching `prefix`, fetched if needed.
    async fn resolve(&self, prefix: &str) -> anyhow::Result<String> {
        if let Some(hash) = self.store.find_source(prefix)? {
            return Ok(hash);
        }
        for peer in self.net.others(&self.cfg.host) {
            let nar = self.store.incoming();
            match self.net.fetch(peer, prefix, &nar).await {
                Ok(hash) if source::matches(&hash, prefix) => {
                    self.store.add_source(&nar, &hash).await?;
                    return Ok(hash);
                }
                Ok(hash) => tracing::warn!("{peer} sent {hash} for {prefix}"),
                Err(e) => tracing::debug!("{peer}: {e:#}"),
            }
            let _ = std::fs::remove_file(nar);
        }
        Err(anyhow!("no host has source {prefix}"))
    }

    /// Newest release of every group.
    fn releases(&self) -> Vec<Signed> {
        let inner = self.lock();
        inner
            .saved
            .groups
            .values()
            .map(|v| v.signed.clone())
            .collect()
    }

    async fn run_loop(&self) -> anyhow::Result<()> {
        let applying = self.lock().saved.applying.clone();
        if let Some((release, instance)) = applying {
            self.finish(&release, &instance).await?;
        }
        let interval = Duration::from_secs(self.cfg.interval);
        loop {
            self.sync().await;
            self.fetch_sources().await;
            let checked = self.check().await;
            self.lock().phase = match checked {
                Ok(()) => Phase::Idle,
                Err(e) => Phase::Waiting {
                    reason: format!("{e:#}"),
                },
            };
            if let Err(e) = self.prune() {
                tracing::warn!("pruning: {e:#}");
            }
            tokio::select! {
                () = tokio::time::sleep(interval) => {}
                () = self.wake.notified() => {}
            }
        }
    }

    /// Takes the newest group releases of every peer.
    async fn sync(&self) {
        let asks = self.net.others(&self.cfg.host).map(|peer| async move {
            match self.net.send(peer, &Request::Releases).await {
                Ok(Reply::Releases(releases)) => {
                    for signed in releases {
                        if let Err(e) = self.offer(signed).await {
                            tracing::warn!("release from {peer}: {e:#}");
                        }
                    }
                }
                Ok(_) => tracing::warn!("{peer}: unexpected reply"),
                Err(e) => tracing::debug!("{peer}: {e:#}"),
            }
        });
        join_all(asks).await;
    }

    /// Fetches the missing sources of kept releases, so this host can apply
    /// them and serve them to peers.
    async fn fetch_sources(&self) {
        let missing: Vec<String> = self
            .kept_sources()
            .into_iter()
            .filter(|hash| !self.store.source(hash).exists())
            .collect();
        for hash in missing {
            let digest = hash.strip_prefix("sha256-").unwrap_or(&hash);
            for peer in self.net.others(&self.cfg.host) {
                let nar = self.store.incoming();
                let fetched = match self.net.fetch(peer, digest, &nar).await {
                    Ok(_) => self.store.add_source(&nar, &hash).await,
                    Err(e) => Err(e),
                };
                match fetched {
                    Ok(()) => break,
                    Err(e) => tracing::debug!("source {} from {peer}: {e:#}", source::short(&hash)),
                }
                let _ = std::fs::remove_file(nar);
            }
        }
    }

    /// Has the apply unit run the desired release if due.
    async fn check(&self) -> anyhow::Result<()> {
        let release = {
            let inner = self.lock();
            let saved = &inner.saved;
            let Some(release) = saved.desired(&self.cfg.group).filter(|_| !saved.paused) else {
                return Ok(());
            };
            let id = release.release.id();
            let running = saved.running.as_ref().is_some_and(|r| r.release.id() == id);
            let held = saved.failure.as_ref().is_some_and(|f| {
                f.id == id && (f.rejected || state::now().saturating_sub(f.at) < self.cfg.retry)
            });
            if running || held {
                return Ok(());
            }
            release.clone()
        };
        let hash = &release.release.source;
        ensure!(
            self.store.source(hash).exists(),
            "source {} not fetched yet",
            source::short(hash)
        );

        let id = release.release.id();
        let instance = format!("{id}-{:x}", state::now());
        self.store.put_release(&release)?;
        self.save(|s| s.applying = Some((release.clone(), instance.clone())))?;
        tracing::info!("applying {id}");
        let started = cmd::run(Command::new("systemctl").args([
            "start",
            "--no-block",
            "--no-ask-password",
            &format!("fleetd-apply@{instance}.service"),
        ]))
        .await;
        if let Err(e) = started {
            self.save(|s| s.applying = None)?;
            return Err(e);
        }
        self.finish(&release, &instance).await
    }

    /// Waits for the apply unit `instance` and records its outcome.
    async fn finish(&self, release: &Verified, instance: &str) -> anyhow::Result<()> {
        self.lock().phase = Phase::Applying {
            id: release.release.id(),
        };
        let outcome = loop {
            tokio::time::sleep(POLL).await;
            let active = Command::new("systemctl")
                .args([
                    "is-active",
                    "--quiet",
                    &format!("fleetd-apply@{instance}.service"),
                ])
                .status()
                .await
                .is_ok_and(|s| s.success());
            match self.outcome(instance) {
                Some(outcome) => break outcome,
                None if !active => {
                    break Outcome {
                        instance: instance.to_owned(),
                        verdict: Verdict::Failed,
                        error: Some("apply unit ended without an outcome".into()),
                    };
                }
                None => {}
            }
        };
        let id = release.release.id();
        self.save(|saved| {
            saved.applying = None;
            match outcome.verdict {
                Verdict::Deployed => {
                    saved.previous = saved.running.replace(release.clone());
                    saved.failure = None;
                }
                verdict => {
                    saved.failure = Some(Failure {
                        id,
                        error: outcome.error.unwrap_or_default(),
                        rejected: verdict == Verdict::Rejected,
                        at: state::now(),
                    });
                }
            }
        })
    }

    /// Outcome of the apply unit `instance`, once written.
    fn outcome(&self, instance: &str) -> Option<Outcome> {
        let bytes = std::fs::read(self.cfg.apply_dir.join("outcome.json")).ok()?;
        let outcome: Outcome = serde_json::from_slice(&bytes).ok()?;
        (outcome.instance == instance).then_some(outcome)
    }

    fn kept_sources(&self) -> Vec<String> {
        let inner = self.lock();
        let saved = &inner.saved;
        let applying = saved.applying.as_ref().map(|(v, _)| v);
        saved
            .groups
            .values()
            .chain(&saved.pin)
            .chain(&saved.running)
            .chain(&saved.previous)
            .chain(applying)
            .map(|v| v.release.source.clone())
            .collect()
    }

    fn prune(&self) -> anyhow::Result<()> {
        let keep = self.kept_sources();
        let keep: Vec<&str> = keep.iter().map(String::as_str).collect();
        let applying = self
            .lock()
            .saved
            .applying
            .as_ref()
            .map(|(v, _)| v.release.id());
        self.store.prune(&keep, applying.as_deref())
    }

    fn save(&self, update: impl FnOnce(&mut Saved)) -> anyhow::Result<()> {
        let mut inner = self.lock();
        update(&mut inner.saved);
        inner.saved.save(&self.store.state())
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[allow(clippy::needless_pass_by_value)] // used with `map_err`
fn text(e: anyhow::Error) -> String {
    format!("{e:#}")
}
