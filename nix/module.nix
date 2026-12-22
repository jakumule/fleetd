# Runs the unprivileged fleetd agent and the root apply unit it starts.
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

  settings = (pkgs.formats.json {}).generate "fleetd.json" {
    host = config.networking.hostName;
    inherit (cfg) group peers signingKey mode connectivityCheck interval retry;
    inherit allowedSigners;
    socket = "/run/fleetd/control.sock";
    stateDir = "/var/lib/fleetd";
    applyDir = "/var/lib/fleetd-apply";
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
        Public key `fleet deploy` and `fleet pin` sign with, through
        `$FLEET_SIGN_PROGRAM` (`ssh-keygen` by default).
      '';
    };
    peers = lib.mkOption {
      type = lib.types.attrsOf (lib.types.strMatching "[0-9a-f]{64}");
      default = {};
      description = ''
        Endpoint ids of the agents by host name, as printed by `fleet id`.
        Peers can read the state of this host, pause and unpin it, and relay
        releases; only signed releases are applied.
      '';
    };
    installCli = lib.mkEnableOption "the `fleet` CLI in the system packages";
    users = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Users allowed to use the `fleet` CLI, which steers every peer.";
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
      description = "Seconds before a failed release is applied again.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.etc."fleetd.json".source = settings;
    environment.systemPackages = lib.mkIf cfg.installCli [cfg.package];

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
