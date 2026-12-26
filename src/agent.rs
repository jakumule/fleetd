//! The agent of a host: keeps releases, syncs them with peers, and has the
//! root apply unit run the one this host should.
//!
//! ```text
//!  fleet deploy/pin ──Publish──> agent ──Offer──> peers (group: all, pin: its host)
//!  fleet pause/resume/unpin ──Act (this host) | Order (signed)──> agent ──Order──> hosts
//!
//!  every `interval` (10s while no peer answers), or when woken by a
//!  request or by a peer reaching it again:
//!    sync: newest group releases from every peer
//!    fetch the sources of kept releases from peers
//!    desired = pin, else this host's group release
//!    paused, running, rejected, or failed within `retry`? ──yes──> idle
//!    start fleetd-apply@<id>-<attempt>, wait for its outcome
//! ```
//!
//! The agent is unprivileged: it only ever asks systemd to start the apply
//! unit, which checks the release on its own. It also serves the nix-daemon
//! the peers' stores as a `cache`, and its own store to them.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{anyhow, bail, ensure};
use futures::future::join_all;
use tokio::process::Command;
use tokio::sync::{Notify, Semaphore, SemaphorePermit};

use crate::config::Config;
use crate::narinfo::{self, HashPart, NarInfo};
use crate::net::Net;
use crate::proto::{Answer, Reply, Request};
use crate::release::{Action, Order, Signed, Target, Verified};
use crate::state::{self, Applying, Failure, Outcome, Phase, Saved, Status, Verdict};
use crate::store::Store;
use crate::{cache, cmd, control, source};

/// Delay between checks of a running apply unit.
const POLL: Duration = Duration::from_secs(2);

/// Delay between syncs while no peer is reachable, so a host coming back
/// online catches up within seconds.
const OFFLINE_RETRY: Duration = Duration::from_secs(10);

/// How long a signed order is valid, in milliseconds.
const ORDER_TTL: u64 = 10 * 60 * 1000;

/// Peers' store queries running at once; more wait.
const MAX_QUERIES: usize = 16;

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
    /// Whether the last sync reached no peer.
    offline: AtomicBool,
    queries: Semaphore,
}

struct Inner {
    saved: Saved,
    phase: Phase,
}

/// Serves requests and applies releases.
pub async fn run(cfg: Config) -> anyhow::Result<()> {
    let store = Store::create(&cfg.state_dir)?;
    let saved = Saved::load(&store.state())?;
    let net = Arc::new(Net::bind(store.key()?, &cfg.peers).await?);
    let agent = Arc::new(Agent {
        cfg,
        net: net.clone(),
        store,
        inner: Mutex::new(Inner {
            saved,
            phase: Phase::Idle,
        }),
        wake: Notify::new(),
        offline: AtomicBool::new(false),
        queries: Semaphore::new(MAX_QUERIES),
    });

    let socket = agent.cfg.socket.clone();
    if let Some(port) = agent.cfg.cache.as_ref().map(|c| c.port) {
        let served = cache::serve(port, net.clone(), agent.cfg.host.clone());
        // Releases still apply without the cache.
        tokio::spawn(async move {
            if let Err(e) = served.await {
                tracing::error!("cache on port {port}: {e:#}");
            }
        });
    }
    tokio::select! {
        res = control::serve(&socket, agent.clone()) => res,
        () = net.serve(agent.clone()) => Err(anyhow!("iroh endpoint closed")),
        res = agent.run_loop() => res,
    }
}

impl Agent {
    pub async fn handle(&self, request: Request, origin: &Origin) -> Answer {
        let is_status = matches!(request, Request::Status);
        // A peer reaching this host means it is back online: sync now.
        if matches!(origin, Origin::Peer(_)) && self.offline.swap(false, Ordering::Relaxed) {
            self.wake.notify_one();
        }
        let done = match (request, origin) {
            (Request::Status, _) => Ok(()),
            (Request::Act(action), Origin::Local) => self.act(action),
            (Request::Order(signed), _) => self.order(signed).await,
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
            (Request::Release(prefix), Origin::Peer(_)) => {
                let found = self.matching(&prefix).into_iter().map(|v| v.signed);
                return Ok(Reply::Releases(found.collect()));
            }
            (Request::NarInfo(hash), Origin::Peer(_)) => {
                return self.nar_info(&hash).await.map(Reply::NarInfo).map_err(text);
            }
            (request, _) => Err(anyhow!("{request:?} not accepted from here")),
        };
        if !is_status {
            self.wake.notify_one();
        }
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
            desired: saved.desired(&self.cfg.group).map(|v| v.release.clone()),
            running: release(&saved.running),
            previous: release(&saved.previous),
            failure: saved.failure.clone(),
            phase: inner.phase.clone(),
        }
    }

    /// Store path of the kept source `hash`, to send to a peer.
    pub fn source(&self, hash: &str) -> anyhow::Result<PathBuf> {
        ensure!(source::is_nar_hash(hash), "unexpected source {hash:?}");
        self.store
            .source(hash)
            .ok_or_else(|| anyhow!("no source {}", source::short(hash)))
    }

    /// This host's store path `hash`, to send to a peer.
    pub async fn nar(&self, hash: &HashPart) -> anyhow::Result<PathBuf> {
        let _permit = self.query().await?;
        narinfo::find(hash)
            .await
            .ok_or_else(|| anyhow!("no store path {hash}"))
    }

    /// Info on this host's store path `hash`, if it shares its store and has
    /// the path signed or content-addressed: another would win the lookup
    /// only for Nix to refuse it.
    async fn nar_info(&self, hash: &HashPart) -> anyhow::Result<Option<NarInfo>> {
        // A miss, not an error: the asking cache would fail the lookup for Nix to retry.
        if self.cfg.cache.is_none() {
            return Ok(None);
        }
        let _permit = self.query().await?;
        let Some(path) = narinfo::find(hash).await else {
            return Ok(None);
        };
        let info = narinfo::query(&path).await?;
        Ok((!info.signatures.is_empty() || info.ca.is_some()).then_some(info))
    }

    /// A slot for a peer's store query, if this host shares its store.
    async fn query(&self) -> anyhow::Result<SemaphorePermit<'_>> {
        let host = &self.cfg.host;
        ensure!(self.cfg.cache.is_some(), "{host} does not share its store");
        Ok(self.queries.acquire().await?)
    }

    /// Keeps a release from the CLI and sends it to its targets.
    async fn publish(&self, signed: Signed, path: Option<PathBuf>) -> anyhow::Result<()> {
        let release = signed.verify(&self.cfg.allowed_signers).await?;
        let hash = &release.release.source;
        match path {
            Some(path) => self.store.add_source(&path, hash).await?,
            None => ensure!(
                self.store.source(hash).is_some(),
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
        self.save(|saved| saved.keep(release, &self.cfg.host))
    }

    /// Takes an order from this host's CLI.
    fn act(&self, action: Action) -> anyhow::Result<()> {
        self.save(|s| s.order(action, state::millis().max(s.ordered + 1)))
    }

    /// Takes a signed order if it is for this host.
    async fn order(&self, signed: Signed) -> anyhow::Result<()> {
        let order: Order = signed.open(&self.cfg.allowed_signers).await?;
        let host = &self.cfg.host;
        ensure!(order.hosts.contains(host), "order not for {host}");
        // A host with new state, or a newer order lost, takes no replay.
        let expired = order.seq.saturating_add(ORDER_TTL) < state::millis();
        ensure!(!expired, "order signed over {}s ago", ORDER_TTL / 1000);
        self.save(|s| s.order(order.action, order.seq))
    }

    /// Full narHash of the source matching `prefix` of a signed release, kept
    /// by this host or a peer, fetched if needed.
    async fn resolve(&self, prefix: &str) -> anyhow::Result<String> {
        let kept = source::unique(self.matching(prefix), |v| &v.release.source, prefix)?;
        let (hash, from) = if let Some(kept) = kept {
            (kept.release.source, None)
        } else {
            let (hash, peer) = self.ask_release(prefix).await?;
            (hash, Some(peer))
        };
        if self.store.source(&hash).is_none() {
            self.fetch(&hash, from).await?;
        }
        Ok(hash)
    }

    /// Kept releases whose source matches `prefix`.
    fn matching(&self, prefix: &str) -> Vec<Verified> {
        let mut kept = self.kept();
        kept.retain(|v| source::matches(&v.release.source, prefix));
        kept
    }

    /// The source matching `prefix` of the releases the peers keep, and a
    /// peer keeping it.
    async fn ask_release(&self, prefix: &str) -> anyhow::Result<(String, &str)> {
        let asks = self.net.others(&self.cfg.host).map(|peer| async move {
            let sources = self.releases_of(peer, prefix).await.unwrap_or_else(|e| {
                tracing::debug!("releases {prefix} from {peer}: {e:#}");
                Vec::new()
            });
            sources.into_iter().map(move |s| (s, peer))
        });
        let found: Vec<_> = join_all(asks).await.into_iter().flatten().collect();
        source::unique(found, |(s, _)| s, prefix)?
            .ok_or_else(|| anyhow!("no signed release has source {prefix}"))
    }

    /// The sources matching `prefix` of the releases `peer` keeps, checked.
    async fn releases_of(&self, peer: &str, prefix: &str) -> anyhow::Result<Vec<String>> {
        let request = Request::Release(prefix.to_owned());
        let Reply::Releases(releases) = self.net.send(peer, &request).await? else {
            bail!("unexpected reply");
        };
        let mut sources = Vec::new();
        for signed in releases {
            let source = signed
                .verify(&self.cfg.allowed_signers)
                .await?
                .release
                .source;
            ensure!(
                source::matches(&source, prefix),
                "sent {source} for {prefix}"
            );
            sources.push(source);
        }
        Ok(sources)
    }

    /// Fetches the source `hash` from the first peer that has it, trying
    /// `first` before the others.
    async fn fetch(&self, hash: &str, first: Option<&str>) -> anyhow::Result<()> {
        let mut peers: Vec<&str> = self.net.others(&self.cfg.host).collect();
        peers.sort_by_key(|p| Some(*p) != first);
        for peer in peers {
            let tmp = self.store.tmp();
            let nar = tmp.with_extension("nar");
            let fetched = async {
                self.net.fetch(peer, hash, &nar).await?;
                let actual = source::hash_nar(&nar).await?;
                ensure!(actual == hash, "sent {actual} as {hash}");
                let path = source::import(&nar, &tmp).await?;
                self.store.add_source(&path, hash).await
            };
            let fetched = fetched.await;
            let _ = std::fs::remove_file(&nar);
            match fetched {
                Ok(()) => return Ok(()),
                Err(e) => tracing::debug!("source {hash} from {peer}: {e:#}"),
            }
        }
        Err(anyhow!("no host sent source {}", source::short(hash)))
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
        if let Some(applying) = applying {
            self.finish(&applying).await?;
        }
        let interval = Duration::from_secs(self.cfg.interval);
        loop {
            let reached = self.sync().await;
            let offline = reached == 0 && self.net.others(&self.cfg.host).next().is_some();
            self.offline.store(offline, Ordering::Relaxed);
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
            let delay = if offline { OFFLINE_RETRY } else { interval };
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                () = self.wake.notified() => {}
            }
        }
    }

    /// Takes the newest group releases of every peer, returning how many
    /// peers answered.
    async fn sync(&self) -> usize {
        let asks = self.net.others(&self.cfg.host).map(|peer| async move {
            match self.net.send(peer, &Request::Releases).await {
                Ok(Reply::Releases(releases)) => {
                    for signed in releases {
                        if let Err(e) = self.offer(signed).await {
                            tracing::warn!("release from {peer}: {e:#}");
                        }
                    }
                    true
                }
                Ok(_) => {
                    tracing::warn!("{peer}: unexpected reply");
                    false
                }
                Err(e) => {
                    tracing::debug!("{peer}: {e:#}");
                    false
                }
            }
        });
        join_all(asks)
            .await
            .into_iter()
            .filter(|reached| *reached)
            .count()
    }

    /// Fetches the missing sources of kept releases, so this host can apply
    /// them and serve them to peers, the desired one first.
    async fn fetch_sources(&self) {
        for Verified { release, .. } in self.kept() {
            let hash = &release.source;
            if self.store.source(hash).is_some() {
                continue;
            }
            if let Err(e) = self.fetch(hash, Some(&release.from)).await {
                tracing::info!("{e:#}");
            }
        }
    }

    /// Has the apply unit run the desired release if due.
    async fn check(&self) -> anyhow::Result<()> {
        let release = {
            let inner = self.lock();
            let due = inner
                .saved
                .due(&self.cfg.group, state::now(), self.cfg.retry);
            let Some(release) = due else {
                return Ok(());
            };
            release.clone()
        };
        let hash = &release.release.source;
        ensure!(
            self.store.source(hash).is_some(),
            "source {} not fetched yet",
            source::short(hash)
        );

        let applying = Applying {
            instance: format!("{}-{:x}", release.release.id(), state::now()),
            release,
        };
        self.store.put_release(&applying.release)?;
        self.save(|s| {
            s.applying = Some(applying.clone());
            Ok(())
        })?;
        tracing::info!("applying {}", applying.instance);
        let started = cmd::run(Command::new("systemctl").args([
            "start",
            "--no-block",
            "--no-ask-password",
            &unit(&applying.instance),
        ]))
        .await;
        if let Err(e) = started {
            self.save(|s| {
                s.applying = None;
                Ok(())
            })?;
            return Err(e);
        }
        self.finish(&applying).await
    }

    /// Waits for the apply unit and records its outcome.
    async fn finish(&self, applying: &Applying) -> anyhow::Result<()> {
        let Applying { release, instance } = applying;
        self.lock().phase = Phase::Applying {
            id: release.release.id(),
            source: release.release.source.clone(),
        };
        let outcome = loop {
            tokio::time::sleep(POLL).await;
            let show = cmd::run(Command::new("systemctl").args([
                "show",
                "--property=ActiveState,Job",
                "--value",
                &unit(instance),
            ]))
            .await?;
            // Read after `show`, so an outcome written as the unit ends is seen.
            match self.outcome(instance) {
                Some(outcome) => break outcome,
                None if ended(&show) => {
                    break Outcome {
                        instance: instance.clone(),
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
                Verdict::Superseded => {}
                verdict => {
                    saved.failure = Some(Failure {
                        id,
                        error: outcome.error.unwrap_or_default(),
                        verdict,
                        at: state::now(),
                    });
                }
            }
            Ok(())
        })
    }

    /// Outcome of the apply unit `instance`, once written.
    fn outcome(&self, instance: &str) -> Option<Outcome> {
        let bytes = std::fs::read(self.cfg.apply_dir.join("outcome.json")).ok()?;
        let outcome: Outcome = serde_json::from_slice(&bytes).ok()?;
        (outcome.instance == instance).then_some(outcome)
    }

    /// Releases whose sources are kept, the desired one first.
    fn kept(&self) -> Vec<Verified> {
        let inner = self.lock();
        let saved = &inner.saved;
        let applying = saved.applying.as_ref().map(|a| &a.release);
        saved
            .desired(&self.cfg.group)
            .into_iter()
            .chain(saved.groups.values())
            .chain(&saved.pin)
            .chain(&saved.running)
            .chain(&saved.previous)
            .chain(applying)
            .cloned()
            .collect()
    }

    fn prune(&self) -> anyhow::Result<()> {
        let kept = self.kept();
        let keep: Vec<&str> = kept.iter().map(|v| v.release.source.as_str()).collect();
        let applying = self
            .lock()
            .saved
            .applying
            .as_ref()
            .map(|a| a.release.release.id());
        self.store.prune(&keep, applying.as_deref())
    }

    /// Applies `update` and persists the state, unless `update` fails.
    fn save(&self, update: impl FnOnce(&mut Saved) -> anyhow::Result<()>) -> anyhow::Result<()> {
        let mut inner = self.lock();
        update(&mut inner.saved)?;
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

fn unit(instance: &str) -> String {
    format!("fleetd-apply@{instance}.service")
}

/// Whether `systemctl show --property=ActiveState,Job --value` describes a
/// unit that ran and has no pending job. A running oneshot is `activating`.
fn ended(show: &str) -> bool {
    let mut lines = show.lines();
    let state = lines.next().unwrap_or_default();
    let job = lines.next().unwrap_or_default();
    matches!(state, "inactive" | "failed") && job.is_empty()
}

#[cfg(test)]
mod tests {
    use super::ended;

    #[test]
    fn unit_end() {
        assert!(ended("inactive\n"));
        assert!(ended("failed\n"));
        assert!(!ended("activating\n"));
        assert!(!ended("active\n"));
        assert!(!ended("inactive\n187611"));
    }
}
