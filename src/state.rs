//! Deploy state of a host: what its agent persists and reports.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::ensure;
use serde::{Deserialize, Serialize};

use crate::release::{Action, Release, Target, Verified};
use crate::store::write_atomic;

/// State surviving agent restarts. The apply unit reads it only to skip
/// activating a superseded release.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    pub paused: bool,
    /// Newest release of every group, kept for peers catching up.
    pub groups: BTreeMap<String, Verified>,
    /// Release overriding this host's group.
    pub pin: Option<Verified>,
    pub running: Option<Verified>,
    pub previous: Option<Verified>,
    pub failure: Option<Failure>,
    /// Release handed to the apply unit, whose outcome is not read yet.
    pub applying: Option<Applying>,
    /// seq of the newest order taken: older ones are replays.
    pub ordered: u64,
    /// seq of the last unpin: older pins are replays.
    pub unpinned: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Applying {
    pub release: Verified,
    /// Apply unit instance: `<release id>-<attempt>`.
    pub instance: String,
}

/// An apply that did not end with the release running.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    /// Release id.
    pub id: String,
    pub error: String,
    /// Failed or rejected.
    pub verdict: Verdict,
    /// Unix time in seconds.
    pub at: u64,
}

/// Outcome the apply unit writes for the agent.
#[derive(Debug, Serialize, Deserialize)]
pub struct Outcome {
    /// Apply unit instance: release id and attempt.
    pub instance: String,
    pub verdict: Verdict,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Deployed,
    /// Transient failure, the build's included when offline; retried later.
    Failed,
    /// Bad release, failed build, or connectivity lost after activation; not
    /// retried.
    Rejected,
    /// Build ended, built or not, once the host wanted another release; not
    /// activated, not a failure.
    Superseded,
}

/// What the agent is doing now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "phase")]
pub enum Phase {
    #[default]
    Idle,
    Waiting {
        reason: String,
    },
    Applying {
        id: String,
        /// narHash of its source.
        source: String,
    },
}

/// A host's state as reported by its agent.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub host: String,
    /// Endpoint id of the host's agent.
    pub endpoint: String,
    pub group: String,
    pub paused: bool,
    /// Release the host should run.
    pub desired: Option<Release>,
    pub running: Option<Release>,
    pub previous: Option<Release>,
    pub failure: Option<Failure>,
    #[serde(flatten)]
    pub phase: Phase,
}

/// One-word summary of a [`Status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Deployed,
    Deploying,
    Waiting,
    Paused,
    Pending,
    Failed,
    Rejected,
    /// No release for this host yet.
    Empty,
}

impl Saved {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        write_atomic(path, &serde_json::to_vec_pretty(self)?, 0o600)
    }

    /// Keeps `release` if it is the newest for its group, or the pin of
    /// `host`; refuses an older pin of `host`, or one older than its unpin.
    pub fn keep(&mut self, release: Verified, host: &str) -> anyhow::Result<()> {
        let seq = release.release.seq;
        let newer = |kept: Option<&Verified>| kept.is_none_or(|k| k.release.seq < seq);
        match release.release.target.clone() {
            Target::Group(group) => {
                if newer(self.groups.get(&group)) {
                    self.groups.insert(group, release);
                }
            }
            Target::Host(target) if target == host => {
                ensure!(
                    seq > self.unpinned && newer(self.pin.as_ref()),
                    "a newer pin or unpin was taken"
                );
                self.pin = Some(release);
            }
            Target::Host(_) => {}
        }
        Ok(())
    }

    /// Takes `action`, ordered at `seq`, unless a newer order was taken.
    pub fn order(&mut self, action: Action, seq: u64) -> anyhow::Result<()> {
        ensure!(seq > self.ordered, "a newer order was taken");
        self.ordered = seq;
        match action {
            Action::Pause => self.paused = true,
            Action::Resume => self.paused = false,
            Action::Unpin => {
                self.pin.take_if(|pin| pin.release.seq < seq);
                self.unpinned = self.unpinned.max(seq);
            }
        }
        Ok(())
    }

    /// The release this host should run.
    pub fn desired(&self, group: &str) -> Option<&Verified> {
        self.pin.as_ref().or_else(|| self.groups.get(group))
    }

    /// The release to apply now: the desired one, unless paused, running,
    /// rejected, or failed less than `retry` seconds ago.
    pub fn due(&self, group: &str, now: u64, retry: u64) -> Option<&Verified> {
        let release = self.desired(group).filter(|_| !self.paused)?;
        let id = release.release.id();
        let running = self.running.as_ref().is_some_and(|r| r.release.id() == id);
        let held = self.failure.as_ref().is_some_and(|f| {
            f.id == id && (f.verdict == Verdict::Rejected || now.saturating_sub(f.at) < retry)
        });
        (!running && !held).then_some(release)
    }
}

impl Status {
    /// Whether the host runs a pin instead of its group's release.
    pub fn pinned(&self) -> bool {
        self.desired
            .as_ref()
            .is_some_and(|r| matches!(r.target, Target::Host(_)))
    }

    /// The failure of the desired release.
    pub fn current_failure(&self) -> Option<&Failure> {
        let desired = self.desired.as_ref()?;
        self.failure.as_ref().filter(|f| f.id == desired.id())
    }

    pub fn state(&self) -> State {
        match &self.phase {
            Phase::Applying { .. } => return State::Deploying,
            _ if self.paused => return State::Paused,
            Phase::Waiting { .. } => return State::Waiting,
            Phase::Idle => {}
        }
        let Some(desired) = &self.desired else {
            return State::Empty;
        };
        if self.running.as_ref() == Some(desired) {
            State::Deployed
        } else {
            match self.current_failure() {
                Some(f) if f.verdict == Verdict::Rejected => State::Rejected,
                Some(_) => State::Failed,
                None => State::Pending,
            }
        }
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Deployed => "deployed",
            Self::Deploying => "deploying",
            Self::Waiting => "waiting",
            Self::Paused => "paused",
            Self::Pending => "pending",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
            Self::Empty => "empty",
        };
        f.write_str(name)
    }
}

/// Unix time in seconds.
pub fn now() -> u64 {
    millis() / 1000
}

/// Unix time in milliseconds.
pub fn millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::Signed;

    fn release(seq: u64) -> Release {
        Release {
            target: Target::Group("default".into()),
            seq,
            source: "sha256-AAAA".into(),
            from: "h".into(),
        }
    }

    fn status(phase: Phase) -> Status {
        Status {
            host: "h".into(),
            endpoint: "i".into(),
            group: "default".into(),
            paused: false,
            desired: Some(release(2)),
            running: Some(release(1)),
            previous: None,
            failure: None,
            phase,
        }
    }

    #[test]
    fn state_precedence() {
        let failure = Failure {
            id: release(2).id(),
            error: "e".into(),
            verdict: Verdict::Failed,
            at: 0,
        };
        let waiting = Phase::Waiting { reason: "r".into() };
        let applying = Phase::Applying {
            id: "2".into(),
            source: "sha256-AAAA".into(),
        };
        let cases = [
            (status(Phase::Idle), State::Pending),
            (
                Status {
                    running: Some(release(2)),
                    ..status(Phase::Idle)
                },
                State::Deployed,
            ),
            (
                Status {
                    failure: Some(failure.clone()),
                    ..status(Phase::Idle)
                },
                State::Failed,
            ),
            (
                Status {
                    failure: Some(Failure {
                        verdict: Verdict::Rejected,
                        ..failure.clone()
                    }),
                    ..status(Phase::Idle)
                },
                State::Rejected,
            ),
            (
                Status {
                    failure: Some(Failure {
                        id: "old".into(),
                        ..failure
                    }),
                    ..status(Phase::Idle)
                },
                State::Pending,
            ),
            (
                Status {
                    desired: None,
                    ..status(Phase::Idle)
                },
                State::Empty,
            ),
            (status(waiting.clone()), State::Waiting),
            (
                Status {
                    paused: true,
                    ..status(waiting)
                },
                State::Paused,
            ),
            (
                Status {
                    paused: true,
                    ..status(applying)
                },
                State::Deploying,
            ),
        ];
        for (status, state) in cases {
            assert_eq!(status.state(), state, "{status:?}");
        }
    }

    fn verified(seq: u64) -> Verified {
        let signed = Signed {
            payload: String::new(),
            signature: String::new(),
        };
        Verified {
            release: release(seq),
            signed,
        }
    }

    #[test]
    fn due_release() {
        let failed = |verdict, at| Failure {
            id: release(2).id(),
            error: "e".into(),
            verdict,
            at,
        };
        let base = || Saved {
            groups: [("default".into(), verified(2))].into(),
            running: Some(verified(1)),
            ..Saved::default()
        };
        let cases = [
            (base(), Some(2)),
            (
                Saved {
                    paused: true,
                    ..base()
                },
                None,
            ),
            (
                Saved {
                    running: Some(verified(2)),
                    ..base()
                },
                None,
            ),
            (
                Saved {
                    pin: Some(verified(3)),
                    ..base()
                },
                Some(3),
            ),
            (
                Saved {
                    failure: Some(failed(Verdict::Failed, 950)),
                    ..base()
                },
                None,
            ),
            (
                Saved {
                    failure: Some(failed(Verdict::Failed, 500)),
                    ..base()
                },
                Some(2),
            ),
            (
                Saved {
                    failure: Some(failed(Verdict::Rejected, 0)),
                    ..base()
                },
                None,
            ),
            (Saved::default(), None),
        ];
        for (saved, due) in cases {
            let got = saved.due("default", 1000, 300).map(|v| v.release.seq);
            assert_eq!(got, due, "{saved:?}");
        }
    }

    #[test]
    fn replays_are_refused() {
        let pin = |seq| Verified {
            release: Release {
                target: Target::Host("h".into()),
                ..release(seq)
            },
            ..verified(seq)
        };
        let mut saved = Saved::default();
        saved.keep(pin(2), "h").unwrap();
        saved.order(Action::Pause, 3).unwrap();
        saved.order(Action::Unpin, 4).unwrap();
        assert!(saved.order(Action::Resume, 3).is_err());
        assert!(saved.paused);
        assert!(saved.keep(pin(2), "h").is_err());
        assert!(saved.pin.is_none());
        saved.keep(pin(6), "h").unwrap();
        // An unpin signed before the pin leaves it.
        saved.order(Action::Unpin, 5).unwrap();
        assert_eq!(saved.pin.map(|v| v.release.seq), Some(6));
    }

    #[test]
    fn status_round_trips_every_phase() {
        let phases = [
            Phase::Idle,
            Phase::Waiting { reason: "r".into() },
            Phase::Applying {
                id: "a".into(),
                source: "s".into(),
            },
        ];
        for phase in phases {
            let status = status(phase);
            let json = serde_json::to_string(&status).unwrap();
            assert_eq!(serde_json::from_str::<Status>(&json).unwrap(), status);
        }
    }
}
