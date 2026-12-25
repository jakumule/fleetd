//! `fleet`: share a NixOS flake across a fleet of hosts.
//!
//! ```text
//!  fleet deploy ──socket──> agent ──iroh──> peer agents
//!   (signs a release)        │ (unprivileged, one per host)
//!                            └──systemctl──> fleetd-apply@ (root)
//!                                              verify, build, activate
//! ```
//!
//! - `cli`: commands of the binary.
//! - `release`, `source`: what is shared, and how it is signed and carried.
//! - `agent`, `state`, `store`: keeping releases and picking the one to apply.
//! - `apply`, `nixos`: the root side, building and activating a release.
//! - `proto`, `control`, `net`: how requests reach an agent, locally or from peers.
//! - `narinfo`, `cache`: sharing store paths with peers, as a binary cache.
//! - `config`: settings written by the NixOS module.
//! - `cmd`: running external tools.

mod agent;
mod apply;
mod cache;
mod cli;
mod cmd;
mod config;
mod control;
mod narinfo;
mod net;
mod nixos;
mod proto;
mod release;
mod source;
mod state;
mod store;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    cli::run().await
}
