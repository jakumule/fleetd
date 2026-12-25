//! Settings written by the NixOS module.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::Deserialize;

/// Settings shared by the CLI, the agent and the apply unit.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// This host, also its `nixosConfigurations` attribute.
    pub host: String,
    /// Group whose releases this host runs unless pinned.
    pub group: String,
    /// Endpoint ids of the agents by host, this one possibly included.
    pub peers: BTreeMap<String, String>,
    /// Control socket of this host's agent.
    pub socket: PathBuf,
    /// The agent's state: key, releases and sources.
    pub state_dir: PathBuf,
    /// The apply unit's state: outcome and GC root.
    pub apply_dir: PathBuf,
    /// `ssh-keygen` allowed signers file for releases.
    pub allowed_signers: PathBuf,
    /// Public key the CLI signs releases and orders with.
    pub signing_key: String,
    pub mode: Mode,
    /// Host that must answer a ping before and after activation.
    pub connectivity_check: String,
    /// Seconds between syncs with peers.
    pub interval: u64,
    /// Seconds before a failed release is applied again.
    pub retry: u64,
    /// The binary cache of the peers' stores, if this host shares its store
    /// with them.
    pub cache: Option<Cache>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cache {
    /// Port on 127.0.0.1.
    pub port: u16,
    /// File with the public half of the key Nix signs this host's builds with.
    pub public_key_file: PathBuf,
}

/// How a checked system is applied.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Switch,
    Boot,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let read =
            || -> anyhow::Result<Self> { Ok(serde_json::from_slice(&std::fs::read(path)?)?) };
        read().with_context(|| format!("reading {}", path.display()))
    }

    /// Every host of the fleet.
    pub fn hosts(&self) -> Vec<String> {
        let mut hosts: Vec<_> = self.peers.keys().cloned().collect();
        if !self.peers.contains_key(&self.host) {
            hosts.push(self.host.clone());
            hosts.sort();
        }
        hosts
    }
}
