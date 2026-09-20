#!/usr/bin/env bash
# Re-verifies a colonia-prover artifact against a public key YOU supply --
# nothing here trusts the artifact file to vouch for itself. Usage:
#   ./verify.sh <artifact.json> <artifact.sig> <issuer.pub> [--replay]
#
# Distribution note (Milestone 1, not a solved story): this still requires
# a Rust toolchain (cargo/rustc) on PATH to build colonia-verify from
# source. That is a real barrier for the non-Rust client this comment
# block claims to be readable by, not a hidden one -- a prebuilt,
# reproducibly-built release binary is the actual fix, and it is not
# implemented yet. Accepted as-is for this milestone; don't mistake this
# for the final design later.
set -euo pipefail

[[ $# -ge 3 ]] || { echo "usage: $0 <artifact.json> <artifact.sig> <issuer.pub> [--replay]" >&2; exit 2; }
artifact="$1"; signature="$2"; pubkey="$3"; shift 3

repo_root="$(cd "$(dirname "$0")" && pwd)"
bin="$repo_root/target/release/colonia-verify"

# Fail with one clear, specific line instead of letting a raw
# "cargo: command not found" surface from deep inside a build attempt.
command -v cargo >/dev/null 2>&1 || {
  echo "error: no Rust toolchain found on PATH (need 'cargo') -- install one from https://rustup.rs" >&2
  exit 1
}

# Only rebuild if the binary is missing or genuinely stale relative to its
# own source (or colonia-common's, which it depends on) -- recompiling on
# every single verification run when nothing changed is real, avoidable
# cost, not extra caution.
source_paths=(
  "$repo_root/crates/colonia-verify"
  "$repo_root/crates/colonia-common"
  "$repo_root/Cargo.toml"
  "$repo_root/Cargo.lock"
)
if [[ ! -x "$bin" ]] || [[ -n "$(find "${source_paths[@]}" -newer "$bin" 2>/dev/null)" ]]; then
  cargo build --release -p colonia-verify --quiet
fi

# All cryptography (SHA-256 + Ed25519) happens in the compiled binary
# below, not in this script -- see crates/colonia-verify/src/lib.rs.
exec "$bin" --artifact "$artifact" --signature "$signature" --pubkey "$pubkey" "$@"
