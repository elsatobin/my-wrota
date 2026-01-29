default:
    @just --list

test:
    cargo test

# run only unit tests
test-unit:
    cargo test --lib

# run only integration tests  
test-integration:
    cargo test --test integration

# run clippy
lint:
    cargo clippy -- -D warnings

# format code
fmt:
    cargo fmt

# check formatting
fmt-check:
    cargo fmt -- --check

# build release
build:
    cargo build --release

# build nix package
build-nix:
    nix build '.#wrota'

# run e2e NixOS VM tests (slow)
test-e2e:
    nix flake check --print-build-logs

# run specific e2e test
test-e2e-single name:
    nix build '.#checks.x86_64-linux.{{name}}' --print-build-logs

# run e2e test interactively (drops into VM shell)
test-e2e-interactive name:
    nix build '.#checks.x86_64-linux.{{name}}.driverInteractive' --print-build-logs
    ./result/bin/nixos-test-driver

# run the example fleet setup
example-fleet:
    #!/usr/bin/env bash
    cd examples
    rm -rf wrota.toml secrets devices
    PATH="../target/release:$PATH" ./fleet-setup.sh

# clean build artifacts
clean:
    cargo clean
    rm -rf result

# run all checks (fast tests + lint + fmt)
check: test lint fmt-check

# run everything including e2e
check-all: check test-e2e

# watch for changes and run tests
watch:
    cargo watch -x test

# enter nix dev shell
shell:
    nix develop

# show current version
version:
    @grep '^version' Cargo.toml | head -1 | cut -d'"' -f2
