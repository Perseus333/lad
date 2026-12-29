{
  description = "lad - minimal setuid-root escalator";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
    in
    {
      packages.${system}.default = pkgs.rustPlatform.buildRustPackage {
        pname = "lad";
        inherit version;
        src = ./.;
        cargoLock.lockFile = ./Cargo.lock;
        # Tests exercise the fixed system PATH and /etc/passwd, which do not
        # exist in the build sandbox. Run them on the host with `cargo test`.
        doCheck = false;
        meta = {
          description = "Minimal setuid-root privilege escalator";
          homepage = "https://github.com/Perseus333/lad";
          license = pkgs.lib.licenses.mit;
          mainProgram = "lad";
          platforms = pkgs.lib.platforms.linux;
        };
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          rustc
          cargo
          clippy
          rustfmt
        ];
      };

      checks.${system}.vm = import ./tests/vm.nix {
        inherit pkgs;
        ladModule = self.nixosModules.default;
      };

      nixosModules.default =
        { ... }:
        {
          security.wrappers.lad = {
            source = "${self.packages.${system}.default}/bin/lad";
            owner = "root";
            group = "wheel";
            permissions = "u+rwx,g+x";
            setuid = true;
          };
        };
    };
}
