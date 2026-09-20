# Local task runner for the colonia workspace.
# Install `just`: https://github.com/casey/just (`cargo install just`).
#
# `just check` is a fast local mirror of the CI gate defined in
# `.github/workflows/ci.yml` — run it before every push. It is a mirror,
# not a substitute: CI is still the authoritative gate that decides whether
# a PR can merge, and it also runs `cargo deny check` (see the `deny`
# recipe below), which is left out of the fast default `check` recipe
# because it refreshes registry/license metadata and is slower than the
# other four checks. Run `just check-full` to include it.

# Every recipe below is a single plain `cargo ...` (or `just ...`)
# invocation with no shell-specific syntax (no pipes, conditionals, etc.),
# so we don't need to force a specific shell on Unix -- `just`'s own
# default (`sh -cu`) is fine there. On Windows we pin PowerShell
# explicitly: Windows ships a `bash.exe` stub in System32 that launches
# WSL, and on a machine with no real Linux distro installed under WSL
# (only Docker Desktop's internal utility VM, which has no /bin/bash) that
# stub fails instead of falling back to Git Bash.
set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

# Default recipe: list available recipes.
default:
    @just --list

# Fast local mirror of CI: fmt check, clippy (deny warnings), tests, audit.
check: fmt-check clippy test audit

# Everything `check` runs, plus `cargo deny check`. This is the full set of
# checks CI actually enforces.
check-full: check deny

fmt-check:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

test:
    cargo test --workspace

audit:
    cargo audit

deny:
    cargo deny check

# Auto-fix formatting in place (not part of `check` — `check` only verifies).
fmt:
    cargo fmt --all
