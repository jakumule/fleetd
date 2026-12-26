# Runs the unprivileged fleetd agent and the root apply unit it starts, and
# with the cache, sets up the nix-daemon's signing key and substituter.
self: {
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.fleetd;
  exe = lib.getExe cfg.package;

  allowedSigners = pkgs.writeText "fleetd-allowed-signers" (
    lib.concatMapStrings (key: "fleetd ${key}\n") cfg.allowedSigners
  );

  settings = (pkgs.formats.json {}).generate "fleetd.json" (
    {
      host = config.networking.hostName;
      inherit (cfg) group peers signingKey mode connectivityCheck interval retry;
      inherit allowedSigners;
      socket = "/run/fleetd/control.sock";
      stateDir = "/var/lib/fleetd";
      applyDir = "/var/lib/fleetd-apply";
    }
    // lib.optionalAttrs cfg.cache.enable {
      cache = {
        inherit (cfg.cache) port;
        publicKeyFile = cacheKey.public;
      };
    }
  );

  # The nix-daemon signs the paths it builds with it.
  cacheKey = {
    dir = "/var/lib/fleetd-cache-key";
    secret = "${cacheKey.dir}/secret";
    public = "${cacheKey.dir}/public";
  };
in {
  options.services.fleetd = {
    enable = lib.mkEnableOption "applying fleetd releases on this host";
    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      description = "fleetd package, providing the `fleet` binary.";
    };
    group = lib.mkOption {
      type = lib.types.str;
      default = "default";
      description = "Group whose releases this host runs unless pinned.";
    };
    allowedSigners = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      description = "SSH public keys allowed to sign releases.";
    };
    signingKey = lib.mkOption {
      type = lib.types.str;
      default = lib.head cfg.allowedSigners;
      defaultText = lib.literalExpression "lib.head allowedSigners";
      description = ''
        Public key the CLI signs releases and orders to other hosts with,
        through `$FLEET_SIGN_PROGRAM` (`ssh-keygen` by default).
      '';
    };
    peers = lib.mkOption {
      type = lib.types.attrsOf (lib.types.strMatching "[0-9a-f]{64}");
      default = {};
      description = ''
        Endpoint ids of the agents by host name, as printed by `fleet id`.
        Peers can read the state of this host and relay releases and orders;
        only signed ones are taken.
      '';
    };
    users = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = ''
        Users allowed to use the `fleet` CLI: they read every peer's state
        and steer this host; steering others takes the signing key.
      '';
    };
    mode = lib.mkOption {
      type = lib.types.enum ["switch" "boot"];
      default = "switch";
      description = "How a checked system is applied.";
    };
    connectivityCheck = lib.mkOption {
      type = lib.types.str;
      description = "Host that must answer a ping before and after activation.";
    };
    interval = lib.mkOption {
      type = lib.types.ints.positive;
      default = 60;
      description = "Seconds between syncs with peers.";
    };
    retry = lib.mkOption {
      type = lib.types.ints.positive;
      default = 300;
      description = "Seconds before a failed release is applied again; a failed build is not retried while online.";
    };
    cache = {
      enable = lib.mkEnableOption ''
        sharing the store with peers: each one can fetch any path of this
        host's store, and this host substitutes from theirs through a binary
        cache the agent serves on localhost. Adds that cache to
        `nix.settings`, has Nix sign every path built on this host with a key
        generated on activation (added to the `secret-key-files` list),
        trusts `keys`, and turns on `nix.settings.fallback`
      '';
      port = lib.mkOption {
        type = lib.types.port;
        default = 5490;
        description = "Port of the binary cache on 127.0.0.1.";
      };
      keys = lib.mkOption {
        type = lib.types.attrsOf (lib.types.strMatching "[^:[:space:]]+:[A-Za-z0-9+/]+=*");
        default = {};
        description = ''
          Public keys of the peers' nix-daemons by host name, as printed by
          `fleet id`; this host's own entry is ignored, so every host can share
          one set. A key is trusted for any store path, so root, or a Nix
          trusted user, on its host has root on this one.
        '';
      };
    };
  };

  config = lib.mkIf cfg.enable {
    environment.etc."fleetd.json".source = settings;

    users.users.fleetd = {
      isSystemUser = true;
      group = "fleetd";
    };
    # Gates the control socket.
    users.groups.fleetd.members = cfg.users;

    security.polkit.enable = true;
    security.polkit.extraConfig = ''
      polkit.addRule(function(action, subject) {
        if (action.id == "org.freedesktop.systemd1.manage-units" &&
            subject.user == "fleetd" &&
            action.lookup("verb") == "start" &&
            action.lookup("unit").indexOf("fleetd-apply@") == 0) {
          return polkit.Result.YES;
        }
      });
    '';

    nix.settings = lib.mkIf cfg.cache.enable {
      extra-substituters = ["http://127.0.0.1:${toString cfg.cache.port}"];
      extra-trusted-public-keys = lib.attrValues (
        lib.removeAttrs cfg.cache.keys [config.networking.hostName]
      );
      secret-key-files = [cacheKey.secret];
      # Build instead when a peer goes offline mid-download.
      fallback = lib.mkDefault true;
    };

    # Before any unit starts or restarts: Nix fails every build while a file
    # in secret-key-files is missing. Both files are complete once the secret is.
    system.activationScripts.fleetd-cache-key = lib.mkIf cfg.cache.enable {
      deps = ["specialfs"];
      text = ''
        if [ ! -e ${cacheKey.secret} ]; then
          mkdir -p ${cacheKey.dir}
          # A leftover of an interrupted run would keep its mode.
          rm -f ${cacheKey.dir}/secret.tmp ${cacheKey.dir}/public.tmp
          (
            umask 077
            ${config.nix.package}/bin/nix-store --generate-binary-cache-key \
              fleetd-${config.networking.hostName} ${cacheKey.dir}/secret.tmp ${cacheKey.dir}/public.tmp
          )
          chmod 644 ${cacheKey.dir}/public.tmp
          mv ${cacheKey.dir}/public.tmp ${cacheKey.public}
          mv ${cacheKey.dir}/secret.tmp ${cacheKey.secret}
        fi
      '';
    };

    systemd.services.fleetd = {
      description = "fleetd agent";
      wantedBy = ["multi-user.target"];
      wants = ["network-online.target"];
      after = ["network-online.target"];
      path = [config.nix.package config.systemd.package pkgs.openssh];
      environment.XDG_CACHE_HOME = "%C/fleetd";
      # The agent reads its settings from /etc at startup.
      restartTriggers = [settings];
      # Keep retrying: a dead agent cannot apply the fix.
      unitConfig.StartLimitIntervalSec = 0;
      serviceConfig = {
        ExecStart = "${exe} agent";
        User = "fleetd";
        Group = "fleetd";
        StateDirectory = "fleetd";
        StateDirectoryMode = "0700";
        CacheDirectory = "fleetd";
        RuntimeDirectory = "fleetd";
        RuntimeDirectoryMode = "0750";
        Restart = "always";
        RestartSec = 10;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
      };
    };

    systemd.services."fleetd-apply@" = {
      description = "Apply fleetd release %i";
      # git: flake inputs fetched with the git fetcher.
      path = [config.nix.package pkgs.git pkgs.iputils pkgs.openssh];
      # Activation runs from inside this unit.
      restartIfChanged = false;
      unitConfig.X-StopOnRemoval = false;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${exe} apply %i";
        StateDirectory = "fleetd-apply";
        StateDirectoryMode = "0755";
        Nice = 19;
        IOSchedulingClass = "idle";
      };
    };
  };
}
