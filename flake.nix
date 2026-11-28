# Pinned Nix development environment (#545).
# Generate and commit the lock with: nix flake lock
# Build: nix develop -c cargo build --locked -p xone
{
  description = "xOneRS development shell pinned to rust-toolchain.toml";
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
    rust-overlay.url = "github:oxalica/rust-overlay";
    rust-overlay.inputs.nixpkgs.follows = "nixpkgs";
    flake-utils.url = "github:numtide/flake-utils";
  };
  outputs = { self, nixpkgs, rust-overlay, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ (import rust-overlay) ];
        };
        rust = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
      in {
        devShells.default = pkgs.mkShell {
          packages = [
            rust
            pkgs.pkg-config
            pkgs.openssl
            pkgs.clang
            pkgs.cmake
            pkgs.git
            pkgs.python3
          ];
          RUST_SRC_PATH = "${rust}/lib/rustlib/src/rust/library";
        };
      });
}
