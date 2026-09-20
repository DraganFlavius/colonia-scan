#!/usr/bin/env bash
# Re-verifies a colonia-prover artifact against a public key YOU supply --
# nothing here trusts the artifact file to vouch for itself. Usage:
#   ./verify.sh <artifact.json> <artifact.sig> <issuer.pub> [--replay]
set -euo pipefail

[[ $# -ge 3 ]] || { echo "usage: $0 <artifact.json> <artifact.sig> <issuer.pub> [--replay]" >&2; exit 2; }
artifact="$1"; signature="$2"; pubkey="$3"; shift 3

# Built from source, right here, every run: you trust this checked-in Rust
# source tree, never a prebuilt binary you can't inspect yourself.
cargo build --release -p colonia-verify --quiet

# All cryptography (SHA-256 + Ed25519) happens in the compiled binary
# below, not in this script -- see crates/colonia-verify/src/lib.rs.
exec "$(dirname "$0")/target/release/colonia-verify" \
  --artifact "$artifact" --signature "$signature" --pubkey "$pubkey" "$@"
