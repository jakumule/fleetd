//! Commands of the `fleet` binary and the status table.

use std::path::PathBuf;

use anyhow::{Context, anyhow};
use clap::{Args, Parser, Subcommand};
use futures::future::join_all;
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::proto::{Reply, Request};
use crate::release::{Action, Order, Payload, Release, Signed, Target};
use crate::state::{self, Phase, State, Status};
use crate::{agent, apply, control, nixos, source};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Settings written by the NixOS module.
    #[arg(long, default_value = "/etc/fleetd.json")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run this host's agent.
    Agent,
    /// Apply a release kept by the agent; run by `fleetd-apply@.service`.
    #[command(hide = true)]
    Apply { instance: String },
    /// Print the endpoint id of this host's agent, to declare it as a peer,
    /// then the public key of its nix-daemon if it shares its store.
    Id,
    /// Show the state of hosts, every one by default.
    Status {
        /// Hosts to show.
        hosts: Vec<String>,
    },
    /// Release the local flake to a group, this host's by default.
    Deploy {
        group: Option<String>,
        #[command(flatten)]
        local: Local,
    },
    /// Make a host run a release instead of its group's.
    Pin {
        host: String,
        /// Source id from `fleet status`; the local flake by default.
        #[arg(conflicts_with_all = ["flake", "skip_build", "skip_eval"])]
        source: Option<String>,
        #[command(flatten)]
        local: Local,
    },
    /// Make a host follow its group again.
    Unpin { host: String },
    /// Stop applying releases on hosts, this one by default.
    Pause(Hosts),
    /// Apply releases again on hosts, this one by default.
    Resume(Hosts),
}

/// The local flake to release.
#[derive(Args)]
struct Local {
    /// Flake to release.
    #[arg(long, default_value = ".")]
    flake: String,
    /// Release without building this host's system first.
    #[arg(long)]
    skip_build: bool,
    /// Release without evaluating the other targets' systems first.
    #[arg(long)]
    skip_eval: bool,
}

#[derive(Args)]
struct Hosts {
    /// Hosts to act on.
    hosts: Vec<String>,
    /// Every host of the fleet.
    #[arg(long, conflicts_with = "hosts")]
    all: bool,
}

pub async fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg = Config::load(&cli.config)?;
    let replies = match cli.command {
        Command::Agent => {
            init_tracing();
            return agent::run(cfg).await;
        }
        Command::Apply { instance } => {
            init_tracing();
            return apply::run(&cfg, &instance).await;
        }
        Command::Id => {
            let reply = control::send(&cfg.socket, &cfg.host, Request::Status).await?;
            let status = status(reply)?.ok_or_else(|| anyhow!("no status"))?;
            println!("{}", status.endpoint);
            if let Some(cache) = &cfg.cache {
                let path = &cache.public_key_file;
                let key = std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?;
                println!("{}", key.trim());
            }
            return Ok(());
        }
        Command::Status { hosts } => {
            let hosts = if hosts.is_empty() { cfg.hosts() } else { hosts };
            each(&cfg, hosts, &Request::Status).await
        }
        Command::Deploy { group, local } => {
            let group = group.unwrap_or_else(|| cfg.group.clone());
            release(&cfg, Target::Group(group), None, &local).await?;
            each(&cfg, cfg.hosts(), &Request::Status).await
        }
        Command::Pin {
            host,
            source,
            local,
        } => {
            release(&cfg, Target::Host(host.clone()), source, &local).await?;
            each(&cfg, vec![host], &Request::Status).await
        }
        Command::Unpin { host } => order(&cfg, vec![host], Action::Unpin).await?,
        Command::Pause(hosts) => order(&cfg, hosts.select(&cfg), Action::Pause).await?,
        Command::Resume(hosts) => order(&cfg, hosts.select(&cfg), Action::Resume).await?,
    };
    print(&replies);
    let failed = replies.iter().filter(|(_, r)| r.is_err()).count();
    anyhow::ensure!(failed == 0, "{failed} host(s) failed");
    Ok(())
}

/// Signs a release for `target` and hands it to this host's agent.
///
/// Its source is the one matching `source`, or the local flake, checked
/// first unless skipped.
async fn release(
    cfg: &Config,
    target: Target,
    source: Option<String>,
    local: &Local,
) -> anyhow::Result<()> {
    let (hash, path) = if let Some(prefix) = source {
        let reply = control::send(&cfg.socket, &cfg.host, Request::Resolve(prefix)).await?;
        let Reply::Source(hash) = reply else {
            return Err(anyhow!("unexpected reply"));
        };
        (hash, None)
    } else {
        let src = source::inspect(&local.flake).await?;
        check(
            cfg,
            &target,
            &source::flake_ref(&src.path, &src.hash),
            local,
        )
        .await?;
        (src.hash, Some(src.path))
    };
    let release = Release {
        target,
        seq: state::millis(),
        source: hash,
        from: cfg.host.clone(),
    };
    eprintln!(
        "signing release {} of {}",
        release.id(),
        source::short(&release.source)
    );
    let publish = Request::Publish {
        release: sign(cfg, &release).await?,
        path,
    };
    control::send(&cfg.socket, &cfg.host, publish).await?;
    Ok(())
}

/// Has `hosts` take `action`, with a signed order unless only this host is.
async fn order(
    cfg: &Config,
    hosts: Vec<String>,
    action: Action,
) -> anyhow::Result<Vec<(String, anyhow::Result<Option<Status>>)>> {
    let request = if matches!(hosts.as_slice(), [host] if *host == cfg.host) {
        Request::Act(action)
    } else {
        let order = Order {
            hosts: hosts.clone(),
            seq: state::millis(),
            action,
        };
        eprintln!("signing the order");
        Request::Order(sign(cfg, &order).await?)
    };
    Ok(each(cfg, hosts, &request).await)
}

async fn sign(cfg: &Config, payload: &impl Payload) -> anyhow::Result<Signed> {
    let program = std::env::var("FLEET_SIGN_PROGRAM").unwrap_or_else(|_| "ssh-keygen".into());
    Signed::sign(payload, &cfg.signing_key, &program).await
}

/// Builds this host's system from `flake`, then evaluates the other hosts
/// `target` reaches, unless skipped.
async fn check(cfg: &Config, target: &Target, flake: &str, local: &Local) -> anyhow::Result<()> {
    if !local.skip_build {
        eprintln!("building {}", cfg.host);
        nixos::build_shown(flake, &cfg.host).await?;
    }
    if local.skip_eval {
        return Ok(());
    }
    let targets = match target {
        Target::Host(host) => vec![host.clone()],
        Target::Group(group) => members(cfg, flake, group).await,
    };
    let others: Vec<&str> = targets
        .iter()
        .map(String::as_str)
        .filter(|h| *h != cfg.host)
        .collect();
    if others.is_empty() {
        return Ok(());
    }
    eprintln!("evaluating {}", others.join(", "));
    let evals = join_all(others.iter().map(|host| nixos::evaluate(flake, host))).await;
    for (host, eval) in others.iter().zip(evals) {
        eval.map_err(|e| e.context(format!("evaluating {host}")))?;
    }
    Ok(())
}

/// Hosts following `group`: as they tell, or as `flake` sets for the offline
/// ones, which will catch up later; the others are reported and left out.
async fn members(cfg: &Config, flake: &str, group: &str) -> Vec<String> {
    let statuses = each(cfg, cfg.hosts(), &Request::Status).await;
    join_all(statuses.into_iter().map(|(host, status)| async move {
        let found = match status {
            Ok(Some(s)) => Ok(s.group),
            Ok(None) => nixos::group(flake, &host).await,
            Err(e) => Err(e),
        };
        match found {
            Ok(g) => (g == group).then_some(host),
            Err(e) => {
                eprintln!("not evaluating {host}: {e:#}");
                None
            }
        }
    }))
    .await
    .into_iter()
    .flatten()
    .collect()
}

impl Hosts {
    fn select(self, cfg: &Config) -> Vec<String> {
        if self.all {
            cfg.hosts()
        } else if self.hosts.is_empty() {
            vec![cfg.host.clone()]
        } else {
            self.hosts
        }
    }
}

/// Sends `request` to every host concurrently, through this host's agent;
/// `None` for an offline host.
async fn each(
    cfg: &Config,
    hosts: Vec<String>,
    request: &Request,
) -> Vec<(String, anyhow::Result<Option<Status>>)> {
    let replies = join_all(
        hosts
            .iter()
            .map(|h| async { status(control::send(&cfg.socket, h, request.clone()).await?) }),
    )
    .await;
    hosts.into_iter().zip(replies).collect()
}

fn status(reply: Reply) -> anyhow::Result<Option<Status>> {
    match reply {
        Reply::Status(status) => Ok(Some(*status)),
        Reply::Offline => Ok(None),
        _ => Err(anyhow!("unexpected reply")),
    }
}

fn print(replies: &[(String, anyhow::Result<Option<Status>>)]) {
    let rows: Vec<[String; 6]> = replies
        .iter()
        .map(|(host, reply)| match reply {
            Ok(Some(s)) => row(s),
            Ok(None) => [host, "", "offline", "", "", ""].map(String::from),
            Err(e) => [
                host.clone(),
                String::new(),
                "error".into(),
                String::new(),
                String::new(),
                format!("{e:#}"),
            ],
        })
        .collect();
    let header = ["HOST", "GROUP", "STATE", "RUNNING", "PREVIOUS", "DETAIL"].map(String::from);
    let mut widths = [0; 5];
    for row in std::iter::once(&header).chain(&rows) {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    for row in std::iter::once(&header).chain(&rows) {
        for (w, cell) in widths.iter().zip(row) {
            print!("{cell:w$}  ");
        }
        println!("{}", row[5]);
    }
}

fn row(s: &Status) -> [String; 6] {
    let state = s.state();
    let desired = s.desired.as_ref().map_or("-", |r| source::short(&r.source));
    let detail = match (&s.phase, s.current_failure()) {
        (Phase::Applying { source, .. }, _) => format!("applying {}", source::short(source)),
        (Phase::Waiting { reason }, _) if state == State::Waiting => reason.clone(),
        (_, Some(f)) => {
            let ago = state::now().saturating_sub(f.at) / 60;
            format!("{desired} {ago}m ago: {}", f.error)
        }
        _ if state == State::Pending => format!("next {desired}"),
        _ => String::new(),
    };
    let group = if s.pinned() {
        format!("{} (pinned)", s.group)
    } else {
        s.group.clone()
    };
    let mut state_text = state.to_string();
    if s.paused && state != State::Paused {
        state_text.push_str(" (paused)");
    }
    let short = |r: &Option<Release>| {
        r.as_ref()
            .map_or("-", |r| source::short(&r.source))
            .to_owned()
    };
    [
        s.host.clone(),
        group,
        state_text,
        short(&s.running),
        short(&s.previous),
        detail,
    ]
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .without_time()
        .with_ansi(false)
        .init();
}
