//! Fixture-gated end-to-end test for the whole Colonia pipeline: real
//! `colonia keygen` / `colonia issue-scope` CLI invocations, a real
//! `run_pipeline` call against the real `fixtures/docker-compose.yml`
//! stack, and a real `colonia_verify::verify_artifact` PASS check on every
//! artifact produced.
//!
//! # Why recon's DNS resolution is faked here, but nothing else is
//! The fixture (`fixtures/docker-compose.yml`) publishes services on
//! non-standard host ports (8081–8093, 8543, 6380, 27018), not 80/443 —
//! nothing listens on those defaults on the host. Bare DNS hostnames
//! (`git-exposed.colonia.test`, …) therefore cannot reach the containers:
//! validators/provers build `http://{host}/...` with an implicit port 80
//! (or 443 for TLS). Every existing fixture-gated test in this workspace
//! already works around this the same way — they pass `localhost:PORT`.
//!
//! This test needs the *DNS-resolution* stage to run too (it's testing
//! `colonia-recon`'s real `resolve_candidates`, not skipping it), so it
//! uses `--seed-host localhost:PORT` (see `colonia_cli`'s module doc) with
//! `colonia_common::recon_contract::FakeDnsResolve` standing in for the
//! system resolver. That fake supplies two facts a local hosts-file setup
//! structurally cannot represent:
//! 1. a CNAME chain (`localhost:8082` → `some-user.github.io`) that
//!    `check_takeover` needs;
//! 2. empty TXT for `colonia.test`, so DNS hygiene (no Docker DNS fixture
//!    exists) can still produce a proven `WeakDnsHygiene` artifact through
//!    the same `DnsResolve` recon/validate/prove share.
//!
//! # Val B triage in this e2e
//! Live OpenAI spend is reserved for the separate `triage-eval` CI job.
//! Here we pass [`SeedAlignedTriageEngine`], whose confirm/reject decisions
//! match the in-wave labeled set (`xss-tn-json-api`,
//! `secret-tn-placeholder`, `secret-borderline-stripe-test-key`) so the
//! full CLI path can assert signed-artifact vs clean-refusal end states
//! for ports 8092 / 8093 without burning API tokens.
//!
//! Every other stage runs for real: live HTTP/TLS/TCP against the running
//! fixture, bounded git walk, single-exchange M2/M3 proofs, Ed25519 signing,
//! artifacts on disk, and independent `colonia_verify::verify_artifact`.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use colonia_common::recon_contract::FakeDnsResolve;
use colonia_common::scope::generate_dev_keypair;
use colonia_common::triage_contract::SeedAlignedTriageEngine;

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

/// Full extended fixture stack: M1 git + takeover, one representative
/// proven artifact for each Milestone 2 mechanism, plus each Milestone 3
/// Val A class (reflected XSS, SSTI, vulnerable software version), plus
/// Val B's JSON-XSS and secret-ambiguous end states through the full
/// CLI prove path.
/// Known-path is asserted as a single class (`ExposedSecretFile` for
/// `/.env`) rather than every seeded fingerprint — running the full table
/// still happens in `check_known_paths`; listing each class here would
/// only duplicate that crate's own fixture tests and inflate this
/// pipeline walk.
#[ignore = "requires fixture stack; set COLONIA_CLI_E2E_TESTS=1"]
#[tokio::test]
async fn full_pipeline_proves_m1_m2_and_m3_val_a_and_all_artifacts_verify() {
    let work_dir = unique_temp_dir("run");
    let keys_dir = work_dir.join("keys");
    let scope_token_path = work_dir.join("scope.json");
    let out_dir = work_dir.join("out");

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

    // `localhost` (bare) is required because unauth probes call
    // `assert_in_scope` on the hostname without the port.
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
        "localhost",
        "--extra-domain",
        "localhost:8081",
        "--extra-domain",
        "localhost:8082",
        "--extra-domain",
        "localhost:8084",
        "--extra-domain",
        "localhost:8085",
        "--extra-domain",
        "localhost:8087",
        "--extra-domain",
        "localhost:8088",
        "--extra-domain",
        "localhost:8090",
        "--extra-domain",
        "localhost:8092",
        "--extra-domain",
        "localhost:8093",
        "--extra-domain",
        "localhost:8543",
        "--extra-domain",
        "localhost:6380",
        "--extra-domain",
        "localhost:27018",
    ]);
    assert!(
        scope_token_path.exists(),
        "issue-scope must write the scope token file"
    );

    let token = colonia_cli::load_and_verify_scope_token(&scope_token_path)
        .expect("the just-issued scope token must load and verify");

    let resolver = FakeDnsResolve::new().with_cname("localhost:8082", "some-user.github.io");
    let recon = colonia_recon::Recon::new(Box::new(resolver), reqwest::Client::new());
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let prover_signing_key = generate_dev_keypair();
    let triage = SeedAlignedTriageEngine;

    let seed_hosts = [
        "localhost:8081",
        "localhost:8082",
        "localhost:8084",
        "localhost:8085",
        // Milestone 3 Val A (vulnerable / old controls only — good/safe hosts
        // are covered by per-crate fixture tests).
        "localhost:8087", // xss-bad
        "localhost:8088", // ssti-vulnerable
        "localhost:8090", // version-banner-old (Apache/2.4.49)
        // Milestone 3 Val B (NeedsProof → triage → signed or refuse).
        "localhost:8092", // xss-json-context (seed: reject)
        "localhost:8093", // secret-ambiguous (placeholder reject, sk_test confirm)
        "localhost:8543",
        "localhost:6380",
        "localhost:27018",
    ]
    .map(str::to_string);

    let summary = colonia_cli::run_pipeline(
        &token,
        "colonia.test",
        &recon,
        &http,
        colonia_validator::DEFAULT_FINGERPRINTS,
        &prover_signing_key,
        &out_dir,
        &colonia_recon::CrtShOptions::default(),
        &seed_hosts,
        true, // --skip-crtsh: colonia.test will never have real CT log entries.
        Some(&triage),
        None, // sqlmap: e2e does not drive active exploitation
    )
    .await
    .expect("the full pipeline must succeed against the real fixture");

    let by_class = &summary.findings_by_class;
    let by_cat = &summary.findings_by_category;

    assert!(
        summary.total_findings >= 11,
        "expected at least M1 + each M2 mechanism + each M3 Val A class + Val B sk_test artifact, got {summary:#?}"
    );

    // Milestone 1
    assert_eq!(
        by_class.get("ExposedGit").copied(),
        Some(1),
        "{by_class:#?}"
    );
    assert_eq!(
        by_class.get("SubdomainTakeover").copied(),
        Some(1),
        "{by_class:#?}"
    );

    // Milestone 2 — one representative class per mechanism (not every
    // known-path fingerprint / every hygiene subclass).
    assert!(
        by_class.get("CorsMisconfiguration").copied().unwrap_or(0) >= 1,
        "response-hygiene (CORS) missing: {by_class:#?}"
    );
    assert!(
        by_class.get("ExposedSecretFile").copied().unwrap_or(0) >= 1,
        "known-path (/.env) missing: {by_class:#?}"
    );
    assert!(
        by_class.get("WeakDnsHygiene").copied().unwrap_or(0) >= 1,
        "dns-hygiene missing: {by_class:#?}"
    );
    assert!(
        by_class.get("WeakTlsConfiguration").copied().unwrap_or(0) >= 1,
        "tls-health missing: {by_class:#?}"
    );
    assert!(
        by_class
            .get("UnauthenticatedNetworkService")
            .copied()
            .unwrap_or(0)
            >= 1,
        "unauth service missing: {by_class:#?}"
    );

    // Milestone 3 Val A
    assert!(
        by_class.get("ReflectedXss").copied().unwrap_or(0) >= 1,
        "reflected XSS missing: {by_class:#?}"
    );
    assert!(
        by_class
            .get("ServerSideTemplateInjection")
            .copied()
            .unwrap_or(0)
            >= 1,
        "SSTI missing: {by_class:#?}"
    );
    assert!(
        by_class
            .get("VulnerableSoftwareVersion")
            .copied()
            .unwrap_or(0)
            >= 1,
        "version-banner / curated CVE match missing: {by_class:#?}"
    );

    for family in [
        "exposed-git",
        "subdomain-takeover",
        "response-hygiene",
        "known-path-exposure",
        "dns-hygiene",
        "tls-health",
        "unauthenticated-network-service",
        "reflected-xss",
        "server-side-template-injection",
        "vulnerable-software-version",
    ] {
        assert!(
            by_cat.get(family).copied().unwrap_or(0) >= 1,
            "run-summary category {family} empty: {by_cat:#?}"
        );
    }

    assert!(out_dir.join("run-summary.json").exists());
    let prover_pub_path = out_dir.join("prover.pub");
    assert!(prover_pub_path.exists());
    assert_eq!(summary.artifacts.len(), summary.total_findings);

    for artifact_summary in &summary.artifacts {
        verify_one_artifact(
            &artifact_summary.artifact_json_path,
            &artifact_summary.artifact_sig_path,
            prover_pub_path.as_path(),
        );
    }

    // ---- Val B end states (seeded eval expectations via SeedAlignedTriageEngine) ----
    // xss-tn-json-api → reject: no *ReflectedXss* artifact for the JSON host.
    // (Confirmed hygiene findings on the same host are unrelated and may still sign.)
    assert!(
        summary
            .artifacts
            .iter()
            .all(|a| { !(a.target == "localhost:8092" && a.vuln_class == "ReflectedXss") }),
        "JSON-context XSS (8092) must be a clean triage refusal — no signed ReflectedXss, got: {:#?}",
        summary
            .artifacts
            .iter()
            .filter(|a| a.target == "localhost:8092")
            .collect::<Vec<_>>()
    );
    // Val A HTML XSS (8087) must still produce a signed ReflectedXss artifact.
    assert!(
        summary
            .artifacts
            .iter()
            .any(|a| a.target == "localhost:8087" && a.vuln_class == "ReflectedXss"),
        "HTML XSS Val A host must still sign; Val B refusal must not suppress it: {summary:#?}"
    );

    // secret-tn-placeholder → reject; secret-borderline-stripe-test-key → confirm.
    let secrets_8093: Vec<_> = summary
        .artifacts
        .iter()
        .filter(|a| a.target == "localhost:8093" && a.vuln_class == "ExposedSecretFile")
        .collect();
    assert_eq!(
        secrets_8093.len(),
        1,
        "secret-ambiguous host must yield exactly one signed ExposedSecretFile \
         (sk_test confirm, placeholder refuse), got {secrets_8093:#?}"
    );
    let secret_8093 = verify_one_artifact(
        &secrets_8093[0].artifact_json_path,
        &secrets_8093[0].artifact_sig_path,
        prover_pub_path.as_path(),
    );
    assert_eq!(
        secret_8093
            .finding
            .evidence
            .extra
            .get("path")
            .and_then(|v| v.as_str()),
        Some("/env-real-shaped"),
        "signed ambiguous-host secret must be the sk_test path, not /env-placeholder: {:?}",
        secret_8093.finding.evidence.extra
    );

    // Prompt 3.6.1 switched VulnerableSoftwareVersion from http-replay to
    // raw-exchange (banner is headers-only; --replay would DRIFT). The
    // CLI path must still PASS the default (non-`--replay`) verify for
    // that class specifically — not only via the all-artifacts loop.
    let version_artifact = summary
        .artifacts
        .iter()
        .find(|a| a.vuln_class == "VulnerableSoftwareVersion")
        .expect("pipeline must have written a VulnerableSoftwareVersion artifact");
    let version_signed = verify_one_artifact(
        &version_artifact.artifact_json_path,
        &version_artifact.artifact_sig_path,
        prover_pub_path.as_path(),
    );
    assert_eq!(
        version_signed.proof_kind, "raw-exchange",
        "VulnerableSoftwareVersion must be RawExchangeProof-shaped after 3.6.1; \
         got proof_kind={:?} at {:?}",
        version_signed.proof_kind, version_artifact.artifact_json_path
    );
    assert_eq!(
        version_signed.finding.vuln_class.name(),
        "VulnerableSoftwareVersion"
    );

    std::fs::remove_dir_all(&work_dir).ok();
}

/// Mirrors exactly what `colonia-verify`'s own CLI does by default (no
/// `--replay`): recompute the evidence hash, verify the internal
/// signature, verify the detached `.sig` file, verify the caller-supplied
/// `--pubkey` matches the artifact's own `signer_pubkey`. Asserts PASS
/// and returns the verified artifact (so callers can inspect `proof_kind`).
fn verify_one_artifact(
    json_path: &Path,
    sig_path: &Path,
    pubkey_path: &Path,
) -> colonia_common::artifact::SignedArtifact {
    let artifact = colonia_verify::verify_artifact(json_path, sig_path, pubkey_path)
        .unwrap_or_else(|err| {
            panic!("colonia-verify must PASS for {json_path:?}, got FAIL: {err}")
        });
    assert!(
        artifact.verify().is_ok(),
        "a colonia-verify PASS must imply SignedArtifact::verify() also succeeds"
    );
    artifact
}
