//! Deploy state of a host: what its agent persists and reports.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::release::{Release, Verified};

/// State surviving agent restarts.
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
    /// Release handed to the apply unit instance, whose outcome is not read
    /// yet.
    pub applying: Option<(Verified, String)>,
}

/// An apply that did not end with the release running.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    /// Release id.
    pub id: String,
    pub error: String,
    /// Never applied again; a newer release is needed.
    pub rejected: bool,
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
    /// Build or activation failure; retried later.
    Failed,
    /// Bad release or broken connectivity; not retried.
    Rejected,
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
    pub pinned: bool,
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
        write_atomic(path, &serde_json::to_vec_pretty(self)?)
    }

    /// The release this host should run.
    pub fn desired(&self, group: &str) -> Option<&Verified> {
        self.pin.as_ref().or_else(|| self.groups.get(group))
    }
}

impl Status {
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
                Some(f) if f.rejected => State::Rejected,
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

/// Writes `bytes` so a crash never leaves a truncated file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::Target;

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
            pinned: false,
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
            rejected: false,
            at: 0,
        };
        let waiting = Phase::Waiting { reason: "r".into() };
        let applying = Phase::Applying { id: "2".into() };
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
                        rejected: true,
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

    #[test]
    fn status_round_trips_every_phase() {
        let phases = [
            Phase::Idle,
            Phase::Waiting { reason: "r".into() },
            Phase::Applying { id: "a".into() },
        ];
        for phase in phases {
            let status = status(phase);
            let json = serde_json::to_string(&status).unwrap();
            assert_eq!(serde_json::from_str::<Status>(&json).unwrap(), status);
        }
    }
}
