{
  description = "OCaml Flake";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
        };

        ocamlPackages = pkgs.ocamlPackages;
      in
      {
        packages.default = ocamlPackages.buildDunePackage {
          pname = "ok";
          version = "0.1.0";

          src = ./.;

          duneVersion = "3";

          # Opam packages needed
          propagatedBuildInputs = with ocamlPackages; [
            mirage-crypto
            argon2
          ];

          # Libraries needed at compile-time
          nativeBuildInputs = [
            pkgs.pkg-config
          ];

          # Libraries needed at runtime
          buildInputs = [
          ];
        };

        devShells.default = pkgs.mkShell {
          packages = [
            ocamlPackages.ocaml
            ocamlPackages.dune_3
            ocamlPackages.ocaml-lsp
            ocamlPackages.ocamlformat
            ocamlPackages.utop
            ocamlPackages.findlib
            ocamlPackages.ocaml-print-intf

            ocamlPackages.argon2
            ocamlPackages.mirage-crypto
          ];
        };
      }
    );
}
