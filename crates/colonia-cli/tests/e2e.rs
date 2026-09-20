//! Fixture-gated end-to-end test for the whole Colonia pipeline: real
//! `colonia keygen` / `colonia issue-scope` CLI invocations, a real
//! `run_pipeline` call against the real `fixtures/docker-compose.yml`
//! stack, and a real `colonia_verify::verify_artifact` PASS check on every
//! artifact produced.
//!
//! # Why recon's DNS resolution is faked here, but nothing else is
//! The Milestone 1 fixture (`fixtures/docker-compose.yml`) publishes its
//! two vulnerable services on non-standard host ports 8081/8082, not port
//! 80 -- nothing listens on port 80 on the host at all. That means a bare
//! DNS hostname (`git-exposed.colonia.test`, `dangling.colonia.test`) can
//! never actually reach either service: `colonia-validator`/`colonia-prover`
//! build plain `http://{host}/...` URLs with an implicit port 80. Every
//! *existing* fixture-gated test in this workspace already works around
//! this the same way -- `colonia-prover`'s own fixture tests
//! (`crates/colonia-prover/src/lib.rs`) call `walk_exposed_git`/
//! `prove_takeover` with the literal host string `"localhost:8081"` /
//! `"localhost:8082"`, never through DNS at all.
//!
//! This test needs the *DNS-resolution* stage to run too (it's testing
//! `colonia-recon`'s real `resolve_candidates`, not skipping it), so it
//! uses `--seed-host localhost:8081`/`--seed-host localhost:8082` (see
//! `colonia_cli`'s module doc for why that flag exists) with
//! `colonia_common::recon_contract::FakeDnsResolve` standing in for the
//! system resolver -- **only** to supply the one fact a local hosts-file
//! setup structurally cannot represent: a CNAME chain. (`/etc/hosts` only
//! maps a name straight to an IP; it cannot express "this name is a CNAME
//! for that other name," which `check_takeover`'s fingerprint match
//! requires.) Every other stage runs for real: real live HTTP GETs against
//! the real running fixture containers (recon's own scope-checked
//! resolution is exercised via `Recon::resolve_candidates`, exactly as
//! `colonia run` calls it), a real bounded git-object walk, a real
//! read-only takeover re-confirmation, real Ed25519 signing, real
//! artifact files written to disk, and a real, independent
//! `colonia_verify::verify_artifact` check on each one afterwards.

use std::path::Path;
use std::process::Command;

use colonia_common::recon_contract::FakeDnsResolve;
use colonia_common::scope::generate_dev_keypair;

fn fixture_e2e_tests_enabled() -> bool {
    if std::env::var("COLONIA_CLI_E2E_TESTS").is_err() {
        eprintln!(
            "skipping colonia-cli e2e test: set COLONIA_CLI_E2E_TESTS=1 with the fixture stack \
             running (docker compose -f fixtures/docker-compose.yml up -d) to run this test"
        );
        return false;
    }
    true
}

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("colonia-cli-e2e-{label}-{}", uuid::Uuid::new_v4()))
}

/// Runs the compiled `colonia` binary with `args`, asserting it exits
/// successfully, and returns its captured stdout (for eyeballing/logging
/// in a test failure, not for parsing).
fn run_colonia_cli(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_colonia"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn the colonia binary with {args:?}: {e}"));
    assert!(
        output.status.success(),
        "colonia {args:?} must exit successfully, got {status:?}\nstdout: {stdout}\nstderr: {stderr}",
        status = output.status,
        stdout = String::from_utf8_lossy(&output.stdout),
        stderr = String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).to_string()
}

#[tokio::test]
async fn full_pipeline_produces_one_exposed_git_and_one_takeover_artifact_and_both_verify() {
    if !fixture_e2e_tests_enabled() {
        return;
    }

    let work_dir = unique_temp_dir("run");
    let keys_dir = work_dir.join("keys");
    let scope_token_path = work_dir.join("scope.json");
    let out_dir = work_dir.join("out");

    // ---- 1. `colonia keygen` (real CLI invocation) -----------------------
    run_colonia_cli(&[
        "keygen",
        "--out",
        keys_dir.to_str().expect("temp path must be valid UTF-8"),
    ]);
    let issuer_key_path = keys_dir.join("issuer.key");
    assert!(issuer_key_path.exists(), "keygen must write issuer.key");
    assert!(
        keys_dir.join("issuer.pub").exists(),
        "keygen must write issuer.pub"
    );

    // ---- 2. `colonia issue-scope` (real CLI invocation) -------------------
    // `--extra-domain` authorizes the exact `host:port` fixture addresses;
    // see this file's own module doc and `colonia_cli`'s module doc for
    // why `git-exposed.colonia.test`/`dangling.colonia.test` alone would
    // not be enough to actually reach the fixture's non-standard ports.
    run_colonia_cli(&[
        "issue-scope",
        "--domain",
        "colonia.test",
        "--days",
        "1",
        "--key",
        issuer_key_path.to_str().unwrap(),
        "--out",
        scope_token_path.to_str().unwrap(),
        "--extra-domain",
        "localhost:8081",
        "--extra-domain",
        "localhost:8082",
    ]);
    assert!(
        scope_token_path.exists(),
        "issue-scope must write the scope token file"
    );

    let token = colonia_cli::load_and_verify_scope_token(&scope_token_path)
        .expect("the just-issued scope token must load and verify");

    // ---- 3. `colonia run`'s pipeline, called directly (not the binary) --
    // See this file's own module doc for why: only this in-process call
    // can inject `FakeDnsResolve` for the one DNS fact
    // (`localhost:8082`'s CNAME) a local hosts-file setup cannot express.
    // This is the exact same `run_pipeline` function the compiled
    // `colonia run` binary calls -- not a reimplementation of it.
    let resolver = FakeDnsResolve::new().with_cname("localhost:8082", "some-user.github.io");
    // No `.with_cname(...)` for "localhost:8081" -- a real exposed-.git
    // host normally has no CNAME at all, and `FakeDnsResolve`'s documented
    // behavior for an unconfigured host is `Ok(None)`, matching that.
    let recon = colonia_recon::Recon::new(Box::new(resolver), reqwest::Client::new());
    let http = reqwest::Client::new();
    // A separate keypair from the scope-token issuer above -- issuer
    // identity and prover signing identity are two distinct roles
    // everywhere else in this codebase too.
    let prover_signing_key = generate_dev_keypair();

    let summary = colonia_cli::run_pipeline(
        &token,
        "colonia.test",
        &recon,
        &http,
        colonia_validator::DEFAULT_FINGERPRINTS,
        &prover_signing_key,
        &out_dir,
        &colonia_recon::CrtShOptions::default(),
        &["localhost:8081".to_string(), "localhost:8082".to_string()],
        true, // --skip-crtsh: colonia.test will never have real CT log entries.
    )
    .await
    .expect("the full pipeline must succeed against the real fixture");

    // ---- 4. Assert exactly two findings, one of each class ---------------
    assert_eq!(
        summary.total_findings, 2,
        "expected exactly two findings (one ExposedGit, one SubdomainTakeover), got {summary:#?}"
    );
    let findings_by_class = &summary.findings_by_class;
    assert_eq!(
        findings_by_class.get("ExposedGit").copied(),
        Some(1),
        "expected exactly one ExposedGit finding, got {findings_by_class:#?}"
    );
    assert_eq!(
        findings_by_class.get("SubdomainTakeover").copied(),
        Some(1),
        "expected exactly one SubdomainTakeover finding, got {findings_by_class:#?}"
    );
    assert_eq!(summary.artifacts.len(), 2);

    // run-summary.json and prover.pub must actually have been written.
    assert!(out_dir.join("run-summary.json").exists());
    let prover_pub_path = out_dir.join("prover.pub");
    assert!(prover_pub_path.exists());

    // ---- 5. `colonia-verify` returns PASS on both artifacts ---------------
    // Calling `colonia_verify::verify_artifact` directly (rather than
    // shelling out to a separately-built `colonia-verify` binary) is
    // deliberate: it is the exact verification logic the compiled binary
    // itself calls (see `crates/colonia-verify/src/main.rs`), and doing it
    // this way doesn't depend on that sibling package's binary having
    // already been built by whatever invoked this test.
    assert_eq!(
        summary.artifacts.len(),
        2,
        "sanity check before verifying each one"
    );
    for artifact_summary in &summary.artifacts {
        let pubkey_path = prover_pub_path.as_path();
        verify_one_artifact(
            &artifact_summary.artifact_json_path,
            &artifact_summary.artifact_sig_path,
            pubkey_path,
        );
    }

    std::fs::remove_dir_all(&work_dir).ok();
}

/// Mirrors exactly what `colonia-verify`'s own CLI does by default (no
/// `--replay`): recompute the evidence hash, verify the internal
/// signature, verify the detached `.sig` file, verify the caller-supplied
/// `--pubkey` matches the artifact's own `signer_pubkey`. Asserts PASS.
fn verify_one_artifact(json_path: &Path, sig_path: &Path, pubkey_path: &Path) {
    let artifact = colonia_verify::verify_artifact(json_path, sig_path, pubkey_path)
        .unwrap_or_else(|err| {
            panic!("colonia-verify must PASS for {json_path:?}, got FAIL: {err}")
        });
    assert!(
        artifact.verify().is_ok(),
        "a colonia-verify PASS must imply SignedArtifact::verify() also succeeds"
    );
}
