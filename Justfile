set shell := ["bash", "-euo", "pipefail", "-c"]

alias l := lint
alias t := test
alias f := fmt
alias cl := clean
alias ck := check

default:
    @just check
    @just fmt
    @just lint
    @just fmt

clean:
    cargo clean

check:
    cargo check --locked --workspace --all-targets

test $RUST_BACKTRACE="full":
    cargo test --locked --workspace
    cargo test --locked --workspace --no-default-features --features ring
    cargo test --locked --workspace --all-features

fmt:
    taplo fmt
    if [ -n "${RUSTFMT:-}" ]; then cargo fmt --all; else cargo +nightly fmt --all; fi

lint:
    cargo clippy --fix --allow-dirty --workspace --all-targets --locked -- -D warnings

ci-check:
    taplo fmt --check
    if [ -n "${RUSTFMT:-}" ]; then cargo fmt --all -- --check; else cargo +nightly fmt --all -- --check; fi
    cargo check --locked --workspace --all-targets
    cargo check --locked --workspace --all-targets --no-default-features --features ring
    cargo check --locked --workspace --all-targets --all-features

ci-lint:
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy --workspace --all-targets --locked --no-default-features --features ring -- -D warnings
    cargo clippy --workspace --all-targets --locked --all-features -- -D warnings
