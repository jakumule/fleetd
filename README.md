# fleetd

Share a NixOS flake across your machines. `fleet deploy` signs the local flake
as a release; every host following that group builds and switches to it,
catching up when it comes back online.

```
$ fleet deploy                 # this host's group; `fleet deploy laptops` for another
$ fleet status
HOST     GROUP             STATE      RUNNING   PREVIOUS  DETAIL
lilith   default           deployed   JieFlVah  N1wLQvoX
ramiel   default (pinned)  deploying  N1wLQvoX  -         applying pKweiSCq
sachiel  default           paused     N1wLQvoX  -

$ fleet pin ramiel             # ramiel runs the local flake instead of its group's
$ fleet pin ramiel N1wLQvoX    # or a source from `fleet status`, e.g. to roll back
$ fleet unpin ramiel           # back to its group
$ fleet pause sachiel          # this host when omitted, every one with --all
$ fleet resume --all
$ fleet id                     # endpoint id of this host's agent, then its nix-daemon's key
```

## Design

- A release is a signed record naming a group or a host, a sequence number
  (publish time), and the flake source by its narHash. It is signed with
  `ssh-keygen -Y sign -n fleetd`, or a drop-in set in `$FLEET_SIGN_PROGRAM`
  such as 1Password's `op-ssh-sign`.
- The source is the flake as Nix copies it to the store. It is
  content-addressed, so the unprivileged agents add it to their store, keep it
  with a GC root, and send it to each other as a NAR: every host builds the
  same store path. Before signing, `deploy` and `pin` build this host's system
  and evaluate the other targets' (`--skip-build`, `--skip-eval` skip them),
  without writing to the flake: `--no-link --no-update-lock-file`. The build
  shows through nix-output-monitor.
- Each host follows one group (`default` unless set) and runs its newest
  release, or its pin. Every agent keeps the newest release of every group, so
  a host coming back online catches up from any peer.
- The agent is unprivileged. To apply a release it starts
  `fleetd-apply@<id>-<attempt>`, the only unit polkit lets it start. That
  root unit checks the signature, the target and that no newer release was
  applied, builds the source's store path with its signed narHash, activates
  with `test`, keeps it only if `connectivityCheck` still answers, then applies
  `switch` or `boot`. A build failing while online, or connectivity lost after
  activation, holds the release until a newer one; other failures are retried
  after `retry`. A build that ends once the host should run another release
  (a pin, an unpin, or a newer release pushed to it meanwhile) is not
  activated; the next build reuses its outputs.
- Agents talk over [iroh](https://www.iroh.computer/), found through n0's
  discovery and relays, and only accept the endpoint ids in `peers`. A peer can
  keep a host on an older signed release, but never make it run anything
  unsigned. Pausing, resuming or unpinning other hosts takes an order signed
  like a release, in the `fleetd-order` namespace. A host refuses orders
  signed over 10 minutes ago or older than the last it took, and pins older
  than its last unpin.
- With `cache.enable`, hosts also share their stores. The agent serves the
  nix-daemon a binary cache on `127.0.0.1`, open to root only, which asks
  every online peer for a path and streams its NAR from the first one that
  has it signed. The agents only relay signatures: Nix signs every path built
  on a host with a key only root reads, and keeps those of the caches it
  substituted from. Every path of the store is shared, as with any binary
  cache, and each key in `cache.keys` is trusted for any path: root, or a Nix
  trusted user, on one host has root on every host trusting its key.
- The CLI talks to its host's agent over `/run/fleetd/control.sock`, which
  relays requests for other hosts. Its directory is restricted to `users`,
  which takes effect from their next login.

## NixOS

```nix
imports = [fleetd.nixosModules.default];
services.fleetd = {
  enable = true;
  allowedSigners = ["ssh-ed25519 AAAA..."];
  connectivityCheck = "1.1.1.1";
  users = ["me"];
  cache.enable = true;  # substitute from the peers' stores
  cache.keys = {
    lilith = "fleetd-lilith:mc+OlQ5c...";  # second line of `fleet id`
  };
  peers = {
    lilith = "1403b682...";  # `fleet id` on each host
    ramiel = "2f901b13...";
  };
};
```

The module runs the agent and the apply unit, and with `cache.enable` sets up
the nix-daemon's key and substituter: get the `fleet` CLI from the package,
e.g. in a dev shell to use the version a flake pins. A new host first runs the
agent without peers, then `fleet id` gives the endpoint id to add to every
host's `peers`, and with `cache.enable` its nix-daemon's key for `cache.keys`.
Paths built before the key existed stay unsigned, so peers skip them. See
`nix/module.nix` for every option.
