//! CLI entry point for `colonia-verify`. Deliberately thin: parse
//! arguments, call into `colonia_verify`'s library functions, and format
//! PASS/FAIL output. All the actual verification/replay logic lives in
//! `crates/colonia-verify/src/lib.rs` — read that for what this tool
//! really checks.

use clap::Parser;
use colonia_common::scope::ScopeToken;
use colonia_common::trust::TrustAnchors;
use colonia_verify::{VerifyError, load_scope_token, replay, verify_artifact};
use std::path::PathBuf;
use std::process::ExitCode;

/// Independently re-verifies a colonia-prover `SignedArtifact` against an
/// externally-supplied public key.
#[derive(Parser)]
#[command(name = "colonia-verify", version, about)]
struct Cli {
    /// Path to the artifact JSON file (e.g. artifact-<id>.json).
    #[arg(long)]
    artifact: PathBuf,

    /// Path to the detached signature file (e.g. artifact-<id>.sig).
    #[arg(long)]
    signature: PathBuf,

    /// Path to the public key of whoever signed this *artifact*: one line of
    /// hex-encoded, 32 raw Ed25519 public-key bytes, obtained out-of-band
    /// from whoever you trust to have signed it -- never read from inside
    /// the artifact file itself. (Not the issuer of the scope token; that is
    /// --issuer-pubkey.)
    #[arg(long)]
    pubkey: PathBuf,

    /// Also re-issue every GET request captured in the proof's evidence,
    /// live, and report whether the live response still matches what was
    /// recorded. Read-only: only ever re-issues the exact GETs already
    /// present in the artifact -- never anything else, and never anything
    /// that could claim or register a dangling resource. Requires
    /// --scope-token: --replay makes live network requests, so (like every
    /// other network-facing operation in this workspace) it is not allowed
    /// to run without an explicit authorization check.
    #[arg(long)]
    replay: bool,

    /// Path to a ScopeToken JSON file authorizing the host(s) about to be
    /// replayed. Required if, and only if, --replay is passed -- the
    /// default (non-replay) check makes no network request at all and
    /// needs no scope token.
    #[arg(long)]
    scope_token: Option<PathBuf>,

    /// With --replay: allow connecting to loopback, private (RFC 1918),
    /// shared (RFC 6598) and unique-local addresses. By default a replay only
    /// connects to globally routable addresses, so evidence (or DNS) cannot
    /// steer it at 127.0.0.1, an internal network or a cloud metadata
    /// service. Link-local, cloud-metadata, multicast and reserved ranges
    /// stay blocked even with this flag.
    #[arg(long, requires = "replay")]
    allow_private_targets: bool,

    /// Public key of an issuer you trust to authorize replays: a file holding
    /// one line of hex-encoded, 32 raw Ed25519 public-key bytes (what
    /// `colonia keygen` writes to `issuer.pub`), obtained out-of-band from
    /// the issuer -- never taken from the scope token itself. Required with
    /// --replay; may be passed more than once. A scope token signed by any
    /// other key is refused, however valid its signature.
    #[arg(long = "issuer-pubkey", value_name = "FILE", requires = "replay")]
    issuer_pubkey: Vec<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    // Checked before any file I/O or network action at all: --replay
    // makes live network requests, so it may not run without an explicit
    // scope authorization to check them against.
    let scope_token: Option<ScopeToken> = if cli.replay {
        let Some(scope_token_path) = &cli.scope_token else {
            println!(
                "FAIL: --replay requires --scope-token <path> (a ScopeToken JSON file authorizing \
                 the host(s) about to be replayed) -- refusing to make any live request without one"
            );
            return ExitCode::FAILURE;
        };
        if cli.issuer_pubkey.is_empty() {
            println!(
                "FAIL: --replay requires --issuer-pubkey <path> (the public key of the issuer you \
                 trust to authorize this replay; a scope token's signature alone only proves it \
                 is self-consistent) -- refusing to make any live request without one"
            );
            return ExitCode::FAILURE;
        }
        let anchors = match TrustAnchors::from_files(&cli.issuer_pubkey) {
            Ok(anchors) => anchors,
            Err(err) => {
                println!("FAIL: --issuer-pubkey rejected: {err}");
                return ExitCode::FAILURE;
            }
        };
        match load_scope_token(scope_token_path, &anchors) {
            Ok(token) => {
                let policy = if cli.allow_private_targets {
                    colonia_common::net_policy::AddressPolicy::AllowPrivate
                } else {
                    colonia_common::net_policy::AddressPolicy::PublicOnly
                };
                Some(token.with_address_policy(policy))
            }
            Err(err) => {
                println!("FAIL: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let artifact = match verify_artifact(&cli.artifact, &cli.signature, &cli.pubkey) {
        Ok(artifact) => artifact,
        Err(err) => {
            print_fail(&err);
            return ExitCode::FAILURE;
        }
    };

    println!(
        "PASS: evidence hash, internal signature, and detached signature all verify under --pubkey \
         (finding {}, target {:?}, proof kind {:?})",
        artifact.finding.id, artifact.finding.target, artifact.proof_kind
    );

    if cli.replay {
        let token = scope_token
            .expect("checked above: cli.replay implies scope_token was loaded successfully");
        return run_replay(&artifact, &token).await;
    }

    ExitCode::SUCCESS
}

async fn run_replay(
    artifact: &colonia_common::artifact::SignedArtifact,
    token: &ScopeToken,
) -> ExitCode {
    // Redirects are held to the scope token, like every other request here.
    let http = match colonia_verify::replay_client(token) {
        Ok(client) => client,
        Err(err) => {
            println!("REPLAY FAIL: could not build the HTTP client: {err}");
            return ExitCode::FAILURE;
        }
    };
    match replay(artifact, &http, token).await {
        Ok(results) => {
            let mut all_matched = true;
            for r in &results {
                let marker = if r.body_matches_recorded_evidence {
                    "match"
                } else {
                    "DRIFT"
                };
                println!(
                    "  replay [{marker}] GET {} -> live HTTP {}",
                    r.url, r.live_status
                );
                all_matched &= r.body_matches_recorded_evidence;
            }
            if all_matched {
                println!(
                    "REPLAY PASS: every live response body still matches the recorded evidence"
                );
                ExitCode::SUCCESS
            } else {
                println!(
                    "REPLAY FAIL: at least one live response no longer matches the recorded evidence"
                );
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            println!("REPLAY FAIL: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_fail(err: &VerifyError) {
    println!("FAIL: {err}");
}
