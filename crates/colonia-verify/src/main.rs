//! CLI entry point for `colonia-verify`. Deliberately thin: parse
//! arguments, call into `colonia_verify`'s library functions, and format
//! PASS/FAIL output. All the actual verification/replay logic lives in
//! `crates/colonia-verify/src/lib.rs` — read that for what this tool
//! really checks.

use clap::Parser;
use colonia_verify::{VerifyError, replay, verify_artifact};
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

    /// Path to the issuer's public key: one line of hex-encoded, 32 raw
    /// Ed25519 public-key bytes, obtained out-of-band from whoever you
    /// trust to have signed this artifact -- never read from inside the
    /// artifact file itself.
    #[arg(long)]
    pubkey: PathBuf,

    /// Also re-issue every GET request captured in the proof's evidence,
    /// live, and report whether the live response still matches what was
    /// recorded. Read-only: only ever re-issues the exact GETs already
    /// present in the artifact -- never anything else, and never anything
    /// that could claim or register a dangling resource.
    #[arg(long)]
    replay: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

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
        return run_replay(&artifact).await;
    }

    ExitCode::SUCCESS
}

async fn run_replay(artifact: &colonia_common::artifact::SignedArtifact) -> ExitCode {
    let http = reqwest::Client::new();
    match replay(artifact, &http).await {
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
