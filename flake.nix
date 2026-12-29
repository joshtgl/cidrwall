{
  description = "Atomically enforce CIDR blocklists with nftables, XDP, and TCX";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    crane.url = "github:ipetkov/crane";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # The version the upgrade test starts from: the last commit before `connections` was added.
    # Move it to the latest release once a release includes the Nix packaging.
    released = {
      url = "github:joshtgl/cidrwall/31b9b78b2457324d1c9d9d2f0c11a9ced6607f52";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      rust-overlay,
      released,
    }:
    let
      systems = [ "x86_64-linux" ];
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f (
            import nixpkgs {
              inherit system;
              overlays = [ rust-overlay.overlays.default ];
            }
          )
        );
      mkPackage = pkgs: pkgs.callPackage ./nix/package.nix { craneLib = crane.mkLib pkgs; };
    in
    {
      packages = forAllSystems (pkgs: {
        cidrwall = mkPackage pkgs;
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.cidrwall;
      });

      overlays.default = final: _prev: {
        cidrwall = self.packages.${final.stdenv.hostPlatform.system}.cidrwall;
      };

      nixosModules.cidrwall = {
        imports = [ ./nix/module.nix ];
        nixpkgs.overlays = [ self.overlays.default ];
      };
      nixosModules.default = self.nixosModules.cidrwall;

      # `package` plus one VM test per scenario and kernel; see nix/tests/default.nix.
      checks = forAllSystems (
        pkgs:
        let
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.cidrwall;
        in
        {
          inherit package;
        }
        // nixpkgs.lib.mapAttrs' (name: nixpkgs.lib.nameValuePair "vm-${name}") (
          import ./nix/tests {
            inherit pkgs;
            inherit (nixpkgs) lib;
            module = self.nixosModules.cidrwall;
            inherit (package.passthru) testBinaries;
            released = pkgs.callPackage "${released}/nix/package.nix" { craneLib = crane.mkLib pkgs; };
          }
        )
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
