//! `colonia-cli`: ties `colonia-recon`, `colonia-validator`, and
//! `colonia-prover` together into one scope-checked pipeline, plus a
//! couple of local-development-only helpers for generating a throwaway
//! signing identity and a throwaway scope token.
//!
//! # This crate does not weaken any downstream crate's own scope check
//! `run_pipeline` never touches the network itself, and never bypasses
//! `assert_in_scope`: it simply calls `colonia-recon`'s,
//! `colonia-validator`'s, and `colonia-prover`'s own public functions,
//! each of which already enforces scope internally (see each crate's own
//! module docs and `crates/colonia-common/CONTRACT.md`). This crate's own
//! job is orchestration and reporting, not authorization -- there is no
//! code path here that could accidentally skip a downstream scope check,
//! because none of those checks live here to skip.
//!
//! # A deliberate addition beyond the literal `colonia run` command shape
//! `colonia run --domain <domain> --scope-token <path> --out <dir>` is
//! exactly the required shape. Two more, *optional* flags are added on
//! top of it -- `--skip-crtsh` and `--seed-host <HOST>` (repeatable) -- for
//! a concrete, structural reason: `crt.sh` certificate-transparency
//! enumeration only discovers real, publicly-issued-certificate hostnames
//! on the public Internet. `colonia.test` (the Milestone 1 fixture's own
//! domain, see `fixtures/README.md`) is not, and never will be, a real
//! domain with real CT log entries -- and the fixture itself, being local
//! `docker compose` on non-standard ports 8081/8082 rather than a real
//! server on port 80, cannot be reached by a bare DNS hostname anyway
//! (nothing listens on port 80 on the host at all -- see
//! `fixtures/docker-compose.yml`'s `ports:` mappings). `--seed-host` lets
//! an operator hand the pipeline a known host (or `host:port`) directly,
//! skipping CT-log discovery for it -- useful for both a local fixture
//! *and* a real operator who already has an inventory of hosts under a
//! domain that CT logs alone would never surface (a host that's never had
//! a certificate issued for it, for instance). `--skip-crtsh` skips the
//! CT-log query entirely, for exactly the "there will never be any real
//! CT entries for this domain" case the fixture is in. See `tests/e2e.rs`
//! for the concrete case both flags exist to make possible: it could not
//! exercise the real pipeline against the real fixture at all without
//! them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use colonia_common::finding::VulnClass;
use colonia_common::scope::{ScopeError, ScopeToken, generate_dev_keypair};
use colonia_common::validator_contract::TakeoverFingerprint;
use colonia_recon::{CrtShOptions, Recon};
use ed25519_dalek::SigningKey;
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

// ---------------------------------------------------------------------
// Scope token loading (`colonia run`'s own eager, up-front check)
// ---------------------------------------------------------------------

/// Everything that can go wrong loading and eagerly verifying a
/// `--scope-token` file for `colonia run`.
///
/// This is deliberately *not* the same type as `colonia-verify`'s
/// `ScopeTokenLoadError`: that one defers signature/expiry verification to
/// `assert_in_scope`, called per-URL, because `--replay` needs to name
/// *which* URL was out of scope. `colonia run` has no single URL to blame
/// yet at load time -- it just needs to reject a bad token immediately,
/// before running any pipeline stage at all -- so it verifies eagerly here
/// and reports specifically *why* (invalid signature vs. expired) rather
/// than only ever surfacing a generic `OutOfScope` error attributed to
/// whatever the first candidate host happened to be.
#[derive(Debug, Error)]
pub enum ScopeTokenLoadError {
    #[error("could not read --scope-token file ({path}): {reason}")]
    Unreadable { path: String, reason: String },
    #[error("--scope-token file ({path}) is not a valid ScopeToken JSON document: {reason}")]
    Malformed { path: String, reason: String },
    #[error("scope token is invalid: {0}")]
    Invalid(#[source] ScopeError),
    #[error("scope token expired at {expires_at} (checked at {now})")]
    Expired {
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    },
}

/// Loads `path` as a [`ScopeToken`] and eagerly verifies it: signature
/// first, then expiry. Returns a specific, distinct error for each way
/// this can fail -- never a single generic "token rejected" message --
/// and rejects immediately, before `colonia run` starts any pipeline
/// stage, exactly as required.
pub fn load_and_verify_scope_token(path: &Path) -> Result<ScopeToken, ScopeTokenLoadError> {
    let text = std::fs::read_to_string(path).map_err(|e| ScopeTokenLoadError::Unreadable {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    let token: ScopeToken =
        serde_json::from_str(&text).map_err(|e| ScopeTokenLoadError::Malformed {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
    token
        .verify_signature()
        .map_err(ScopeTokenLoadError::Invalid)?;
    let now = Utc::now();
    if token.is_expired(now) {
        return Err(ScopeTokenLoadError::Expired {
            expires_at: token.expires_at,
            now,
        });
    }
    Ok(token)
}

/// A short, stable, non-secret identifier for a [`ScopeToken`], for
/// `run-summary.json`'s `scope_token_id` field. `ScopeToken` itself has no
/// `id` field (see `colonia_common::scope`) -- it's an authorization
/// document, not an entity with its own identity -- so this derives one:
/// the hex-encoded SHA-256 of the token's own signature bytes. Two
/// genuinely different tokens essentially never collide here (that would
/// require an Ed25519 signature collision); the same token re-loaded
/// always produces the same id, which is all a run-summary log needs.
fn scope_token_id(token: &ScopeToken) -> String {
    hex::encode(Sha256::digest(token.signature))
}

fn vuln_class_name(vuln_class: VulnClass) -> &'static str {
    match vuln_class {
        VulnClass::ExposedGit => "ExposedGit",
        VulnClass::SubdomainTakeover => "SubdomainTakeover",
        VulnClass::MissingSecurityHeaders => "MissingSecurityHeaders",
        VulnClass::InsecureCookie => "InsecureCookie",
        VulnClass::CorsMisconfiguration => "CorsMisconfiguration",
        VulnClass::ClickjackingExposure => "ClickjackingExposure",
        VulnClass::OpenRedirect => "OpenRedirect",
        VulnClass::ExposedSecretFile => "ExposedSecretFile",
        VulnClass::ExposedBackupFile => "ExposedBackupFile",
        VulnClass::ExposedAdminPanel => "ExposedAdminPanel",
        VulnClass::ExposedApiDocumentation => "ExposedApiDocumentation",
        VulnClass::DirectoryListingEnabled => "DirectoryListingEnabled",
        VulnClass::WeakDnsHygiene => "WeakDnsHygiene",
        VulnClass::WeakTlsConfiguration => "WeakTlsConfiguration",
        VulnClass::UnauthenticatedNetworkService => "UnauthenticatedNetworkService",
    }
}

// ---------------------------------------------------------------------
// The pipeline itself
// ---------------------------------------------------------------------

/// One artifact written by a [`run_pipeline`] call.
#[derive(Debug, Clone, Serialize)]
pub struct ArtifactSummary {
    pub finding_id: Uuid,
    pub vuln_class: &'static str,
    pub target: String,
    pub artifact_json_path: PathBuf,
    pub artifact_sig_path: PathBuf,
}

/// The `run-summary.json` written to `--out` at the end of every
/// [`run_pipeline`] call: what was scanned, when, under which scope token,
/// and what was found.
#[derive(Debug, Clone, Serialize)]
pub struct RunSummary {
    pub target: String,
    pub timestamp: DateTime<Utc>,
    pub scope_token_id: String,
    pub findings_by_class: BTreeMap<String, usize>,
    pub total_findings: usize,
    pub artifacts: Vec<ArtifactSummary>,
}

/// Runs the full recon -> validate -> prove pipeline for one
/// operator-authorized `domain`, and writes every resulting
/// [`colonia_common::artifact::SignedArtifact`] plus a `run-summary.json`
/// to `output_dir`.
///
/// `recon` is passed in already-constructed (rather than built internally
/// from `domain` alone) specifically so callers -- `colonia run` for real
/// use, `tests/e2e.rs` for the fixture -- can choose its `DnsResolve`
/// implementation. See this module's own doc comment and `tests/e2e.rs`'s
/// module doc for why the fixture-gated end-to-end test needs that.
///
/// Every network-touching call this function makes is one of
/// `colonia-recon`'s, `colonia-validator`'s, or `colonia-prover`'s own
/// public functions -- each of which independently enforces
/// `assert_in_scope` before doing any I/O. This function calls no network
/// API of its own.
#[allow(clippy::too_many_arguments)]
pub async fn run_pipeline(
    token: &ScopeToken,
    domain: &str,
    recon: &Recon,
    http: &reqwest::Client,
    fingerprints: &[TakeoverFingerprint],
    signing_key: &SigningKey,
    output_dir: &Path,
    crtsh_options: &CrtShOptions,
    seed_hosts: &[String],
    skip_crtsh: bool,
) -> anyhow::Result<RunSummary> {
    // ---- Stage 1: recon --------------------------------------------
    let mut candidates: Vec<String> = if skip_crtsh {
        tracing::info!(
            domain,
            "stage 1/3 (recon): --skip-crtsh set; using only --seed-host candidates"
        );
        Vec::new()
    } else {
        tracing::info!(
            domain,
            "stage 1/3 (recon): querying crt.sh for candidate subdomains"
        );
        colonia_recon::crtsh::enumerate_subdomains(http, domain, crtsh_options).await?
    };
    for seed in seed_hosts {
        if !candidates.iter().any(|c| c.eq_ignore_ascii_case(seed)) {
            candidates.push(seed.clone());
        }
    }
    let candidates_in = candidates.len();
    let recon_results = recon.resolve_candidates(token, candidates).await;
    tracing::info!(
        candidates_in,
        recon_results_out = recon_results.len(),
        "stage 1/3 (recon): complete"
    );

    // ---- Stage 2: validate ------------------------------------------
    tracing::info!(
        recon_results_in = recon_results.len(),
        "stage 2/3 (validate): confirming candidates"
    );
    let mut confirmed_candidates = Vec::new();
    for recon_result in &recon_results {
        if let Some(candidate) =
            colonia_validator::check_takeover(token, recon_result, fingerprints, http).await
        {
            confirmed_candidates.push(candidate);
        }
        match colonia_validator::check_exposed_git(&recon_result.host, http, token).await {
            Ok(Some(candidate)) => confirmed_candidates.push(candidate),
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    host = %recon_result.host,
                    error = %err,
                    "check_exposed_git failed for this host; skipping it"
                );
            }
        }
    }
    tracing::info!(
        candidates_out = confirmed_candidates.len(),
        "stage 2/3 (validate): complete"
    );

    // ---- Stage 3: prove ------------------------------------------------
    tracing::info!(
        candidates_in = confirmed_candidates.len(),
        "stage 3/3 (prove): proving and signing confirmed candidates"
    );
    let mut written = Vec::new();
    for candidate in &confirmed_candidates {
        match colonia_prover::prove_sign_and_write(token, candidate, http, signing_key, output_dir)
            .await
        {
            Ok((artifact, json_path, sig_path)) => written.push((artifact, json_path, sig_path)),
            Err(err) => {
                tracing::warn!(
                    target = %candidate.finding_draft.target,
                    error = %err,
                    "failed to prove/sign/write this candidate; skipping it"
                );
            }
        }
    }
    tracing::info!(artifacts_out = written.len(), "stage 3/3 (prove): complete");

    // ---- Write run-summary.json -------------------------------------
    let mut findings_by_class: BTreeMap<String, usize> = BTreeMap::new();
    let mut artifacts = Vec::with_capacity(written.len());
    for (artifact, json_path, sig_path) in &written {
        let class_name = vuln_class_name(artifact.finding.vuln_class);
        *findings_by_class.entry(class_name.to_string()).or_insert(0) += 1;
        artifacts.push(ArtifactSummary {
            finding_id: artifact.finding.id,
            vuln_class: class_name,
            target: artifact.finding.target.clone(),
            artifact_json_path: json_path.clone(),
            artifact_sig_path: sig_path.clone(),
        });
    }

    let summary = RunSummary {
        target: domain.to_string(),
        timestamp: Utc::now(),
        scope_token_id: scope_token_id(token),
        findings_by_class,
        total_findings: artifacts.len(),
        artifacts,
    };

    std::fs::create_dir_all(output_dir)?;
    let summary_path = output_dir.join("run-summary.json");
    std::fs::write(&summary_path, serde_json::to_string_pretty(&summary)?)?;
    tracing::info!(path = %summary_path.display(), "run-summary.json written");

    // The prover's public key, so anything downstream (colonia-verify, an
    // operator, this crate's own e2e test) can find the exact key that
    // signed this run's artifacts without having to already know it out
    // of band.
    let prover_pub_path = output_dir.join("prover.pub");
    std::fs::write(
        &prover_pub_path,
        hex::encode(signing_key.verifying_key().to_bytes()),
    )?;

    Ok(summary)
}

// ---------------------------------------------------------------------
// `colonia keygen` / `colonia issue-scope`: LOCAL DEV TOOLS ONLY
// ---------------------------------------------------------------------
//
// Neither of these is the production signing/issuance flow. See
// `colonia_common::scope::generate_dev_keypair`'s own doc comment (which
// both of these build directly on): a production issuer keypair, and a
// production scope-token issuer, must never be generated by, or live
// inside, this codebase. These exist so Milestone 1 has *something* to
// exercise the pipeline with locally, not as a template for how a real
// deployment should manage either.

/// LOCAL DEV TOOL: generates a throwaway Ed25519 keypair and writes it to
/// `out_dir/issuer.key` (hex-encoded 32-byte seed) and `out_dir/issuer.pub`
/// (hex-encoded 32-byte public key). Not the production key-management
/// story -- see this module's own doc comment.
pub fn keygen(out_dir: &Path) -> anyhow::Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(out_dir)?;
    let signing_key = generate_dev_keypair();

    let key_path = out_dir.join("issuer.key");
    std::fs::write(&key_path, hex::encode(signing_key.to_bytes()))?;

    let pub_path = out_dir.join("issuer.pub");
    std::fs::write(
        &pub_path,
        hex::encode(signing_key.verifying_key().to_bytes()),
    )?;

    Ok((key_path, pub_path))
}

/// Reads a 32-byte hex-encoded Ed25519 signing key seed from `path` --
/// the exact format [`keygen`] writes to `issuer.key`.
pub fn load_signing_key(path: &Path) -> anyhow::Result<SigningKey> {
    let hex_str = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("could not read signing key file {path:?}: {e}"))?;
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| anyhow::anyhow!("signing key file {path:?} is not valid hex: {e}"))?;
    let array: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        anyhow::anyhow!(
            "signing key file {path:?} must contain exactly 32 bytes (a hex-encoded Ed25519 seed), got {n}",
            n = bytes.len()
        )
    })?;
    Ok(SigningKey::from_bytes(&array))
}

/// LOCAL DEV TOOL: self-signs a short-lived [`ScopeToken`] authorizing
/// `domain` and `*.{domain}`, using `signing_key`. Not the production
/// issuance flow -- see this module's own doc comment.
///
/// `extra_domains` lets the caller authorize additional exact
/// `host[:port]` entries alongside `domain`/`*.{domain}` -- see this
/// module's top doc comment for why `colonia run`'s `--seed-host` and this
/// function's `--extra-domain` exist together (a host on a non-standard
/// port, or one that will never itself be `domain` or a plain subdomain of
/// it, still needs an exact scope grant to be authorized at all).
pub fn issue_scope(
    domain: &str,
    extra_domains: &[String],
    days: i64,
    signing_key: &SigningKey,
) -> ScopeToken {
    let issued_at = Utc::now();
    let expires_at = issued_at + Duration::days(days);
    let mut domains = vec![domain.to_string(), format!("*.{domain}")];
    domains.extend(extra_domains.iter().cloned());
    ScopeToken::sign_new(domains, issued_at, expires_at, signing_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::scope::assert_in_scope;

    fn write_token(dir: &Path, token: &ScopeToken) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join("scope.json");
        std::fs::write(&path, serde_json::to_string(token).unwrap()).unwrap();
        path
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("colonia-cli-test-{label}-{}", Uuid::new_v4()))
    }

    #[test]
    fn load_and_verify_accepts_a_valid_unexpired_token() {
        let signing_key = generate_dev_keypair();
        let token = ScopeToken::sign_new(
            vec!["example.com".to_string()],
            Utc::now(),
            Utc::now() + Duration::hours(1),
            &signing_key,
        );
        let dir = unique_temp_dir("valid-token");
        let path = write_token(&dir, &token);

        let loaded = load_and_verify_scope_token(&path).expect("a valid token must load");
        assert_eq!(loaded.domains, token.domains);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_and_verify_rejects_a_tampered_token_with_invalid_reason() {
        let signing_key = generate_dev_keypair();
        let mut token = ScopeToken::sign_new(
            vec!["example.com".to_string()],
            Utc::now(),
            Utc::now() + Duration::hours(1),
            &signing_key,
        );
        token.signature[0] ^= 0xFF;
        let dir = unique_temp_dir("tampered-token");
        let path = write_token(&dir, &token);

        let err = load_and_verify_scope_token(&path).unwrap_err();
        assert!(
            matches!(err, ScopeTokenLoadError::Invalid(_)),
            "a tampered signature must be reported as Invalid, not any other reason, got {err:?}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_and_verify_rejects_an_expired_token_with_expired_reason() {
        let signing_key = generate_dev_keypair();
        let token = ScopeToken::sign_new(
            vec!["example.com".to_string()],
            Utc::now() - Duration::hours(2),
            Utc::now() - Duration::hours(1),
            &signing_key,
        );
        let dir = unique_temp_dir("expired-token");
        let path = write_token(&dir, &token);

        let err = load_and_verify_scope_token(&path).unwrap_err();
        assert!(
            matches!(err, ScopeTokenLoadError::Expired { .. }),
            "an expired token must be reported as Expired specifically, not any other reason, got {err:?}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_and_verify_reports_a_malformed_file_distinctly() {
        let dir = unique_temp_dir("malformed-token");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("scope.json");
        std::fs::write(&path, "not json at all").unwrap();

        let err = load_and_verify_scope_token(&path).unwrap_err();
        assert!(matches!(err, ScopeTokenLoadError::Malformed { .. }));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_and_verify_reports_a_missing_file_distinctly() {
        let missing = unique_temp_dir("missing-token").join("does-not-exist.json");
        let err = load_and_verify_scope_token(&missing).unwrap_err();
        assert!(matches!(err, ScopeTokenLoadError::Unreadable { .. }));
    }

    #[test]
    fn keygen_then_load_signing_key_round_trips() {
        let dir = unique_temp_dir("keygen");
        let (key_path, pub_path) = keygen(&dir).expect("keygen must succeed");
        assert!(key_path.exists());
        assert!(pub_path.exists());

        let loaded_key = load_signing_key(&key_path).expect("must load the key back");
        let pub_hex = std::fs::read_to_string(&pub_path).unwrap();
        assert_eq!(
            hex::encode(loaded_key.verifying_key().to_bytes()),
            pub_hex,
            "the loaded key's public half must match what keygen wrote to issuer.pub"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn issue_scope_authorizes_the_domain_its_wildcard_and_any_extra_domains() {
        let dir = unique_temp_dir("issue-scope");
        let (key_path, _pub_path) = keygen(&dir).expect("keygen must succeed");
        let signing_key = load_signing_key(&key_path).unwrap();

        let token = issue_scope(
            "colonia.test",
            &["localhost:8081".to_string(), "localhost:8082".to_string()],
            1,
            &signing_key,
        );

        assert!(assert_in_scope(&token, "colonia.test").is_ok());
        assert!(assert_in_scope(&token, "git-exposed.colonia.test").is_ok());
        assert!(assert_in_scope(&token, "dangling.colonia.test").is_ok());
        assert!(assert_in_scope(&token, "localhost:8081").is_ok());
        assert!(assert_in_scope(&token, "localhost:8082").is_ok());
        assert!(assert_in_scope(&token, "totally-different.example.com").is_err());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn issue_scope_respects_the_requested_expiry_in_days() {
        let signing_key = generate_dev_keypair();
        let token = issue_scope("example.com", &[], 7, &signing_key);
        let expected_expiry = token.issued_at + Duration::days(7);
        // Allow a small slop for wall-clock time elapsed during the test.
        let diff = (token.expires_at - expected_expiry).num_seconds().abs();
        assert!(
            diff < 5,
            "expires_at should be issued_at + 7 days, got a {diff}s difference"
        );
    }

    #[test]
    fn scope_token_id_is_stable_for_the_same_token_and_differs_for_a_different_one() {
        let signing_key = generate_dev_keypair();
        let token_a = ScopeToken::sign_new(
            vec!["a.example.com".to_string()],
            Utc::now(),
            Utc::now() + Duration::hours(1),
            &signing_key,
        );
        let token_b = ScopeToken::sign_new(
            vec!["b.example.com".to_string()],
            Utc::now(),
            Utc::now() + Duration::hours(1),
            &signing_key,
        );

        assert_eq!(scope_token_id(&token_a), scope_token_id(&token_a));
        assert_ne!(scope_token_id(&token_a), scope_token_id(&token_b));
    }
}
