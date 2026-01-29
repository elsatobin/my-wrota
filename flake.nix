{
  description = "wrota - secrets management for nix deployments";

  inputs = {
    nixpkgs = {
      url = "github:NixOS/nixpkgs/nixos-25.11";
    };
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    systems = {
      url = "github:nix-systems/default";
    };
  };

  outputs = {
    self,
    nixpkgs,
    rust-overlay,
    systems,
  }: let
    supportedSystems = import systems;
    forAllSystems = f: nixpkgs.lib.genAttrs supportedSystems (system: f system);

    mkPkgs = system:
      import nixpkgs {
        inherit system;
        overlays = [
          rust-overlay.overlays.default
        ];
      };

    mkModules = system:
      import ./nix {
        pkgs = mkPkgs system;
      };

    mkPackage = pkgs: let
      cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
    in
      pkgs.rustPlatform.buildRustPackage {
        pname = "wrota";
        version = cargoToml.package.version;
        src = ./.;
        cargoLock.lockFile = ./Cargo.lock;

        nativeBuildInputs = with pkgs; [pkg-config];
        buildInputs = with pkgs; [openssl];

        meta = {
          description = "secrets management for nix deployments";
          homepage = "https://github.com/karol-broda/wrota";
          license = pkgs.lib.licenses.mit;
          mainProgram = "wrota";
        };
      };
  in {
    packages = forAllSystems (
      system: let
        pkgs = mkPkgs system;
      in {
        default = mkPackage pkgs;
        wrota = mkPackage pkgs;
      }
    );

    nixosModules = {
      default = import ./nix/modules/wrota.nix;
      wrota = import ./nix/modules/wrota.nix;
    };

    devShells = forAllSystems (
      system: let
        modules = mkModules system;
      in {
        inherit (modules.shells) default nightly wasm;
      }
    );

    overlays = {
      default = final: prev: {
        wrota = mkPackage final;
      };
    };

    formatter = forAllSystems (system: (mkPkgs system).alejandra);

    checks = nixpkgs.lib.genAttrs ["x86_64-linux" "aarch64-linux"] (
      system: let
        pkgs = mkPkgs system;
        wrota = mkPackage pkgs;
        tests = import ./nix/tests {inherit pkgs wrota;};
      in {
        inherit (tests) basic permissions wrongKey noKeyLeaks noSecretsOnDisk bundleIsolation inject injectWorkflow bootInjectedImage;
      }
    );
  };
}
