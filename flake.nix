{
  description = "Share a NixOS flake across a fleet of hosts";

  inputs.nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    systems = ["x86_64-linux" "aarch64-linux"];
    forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
  in {
    packages = forAll (pkgs: {
      default = pkgs.rustPlatform.buildRustPackage {
        pname = "fleetd";
        version = (fromTOML (builtins.readFile ./Cargo.toml)).package.version;
        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [./Cargo.toml ./Cargo.lock ./src];
        };
        cargoLock.lockFile = ./Cargo.lock;
        # iroh's TLS backend links nixpkgs' AWS-LC.
        nativeBuildInputs = [pkgs.pkg-config pkgs.rustPlatform.bindgenHook pkgs.makeWrapper];
        buildInputs = [pkgs.aws-lc];
        nativeCheckInputs = [pkgs.openssh];
        # nix-output-monitor shows the CLI's check builds.
        postFixup = ''
          wrapProgram $out/bin/fleet --suffix PATH : ${pkgs.lib.makeBinPath [pkgs.nix-output-monitor]}
        '';
        meta.mainProgram = "fleet";
      };
    });

    devShells = forAll (pkgs: {
      default = pkgs.mkShell {
        inputsFrom = [self.packages.${pkgs.stdenv.hostPlatform.system}.default];
        packages = [pkgs.clippy pkgs.rustfmt pkgs.rust-analyzer];
      };
    });

    nixosModules.default = import ./nix/module.nix self;

    formatter = forAll (pkgs: pkgs.alejandra);
  };
}
