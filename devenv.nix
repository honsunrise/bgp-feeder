{
  pkgs,
  inputs,
  ...
}:
{
  overlays = [ inputs.rust-overlay.overlays.default ];

  languages.rust = {
    enable = true;
    toolchainFile = ./rust-toolchain.toml;
    lsp.enable = true;
  };

  env.RUSTFMT = "${pkgs.rust-bin.nightly."2026-12-16".rustfmt}/bin/rustfmt";
  env.RUST_BACKTRACE = "1";

  packages = [
    pkgs.cmake
    pkgs.just
    pkgs.taplo
  ];

  scripts.rust-check.exec = ''
    set -e
    cd "$DEVENV_ROOT"
    just ci-check
    just ci-lint
    just test
  '';
}
