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
//! `docker compose` on non-standard ports (8081–8093 HTTP, 8543 TLS, 6380
//! Redis, 27018 Mongo) rather than a real server on port 80/443, cannot be
//! reached by a bare DNS hostname anyway (nothing listens on those
//! defaults on the host -- see `fixtures/docker-compose.yml`'s `ports:`
//! mappings). `--seed-host` lets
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
//!
//! # Val B triage
//! [`run_pipeline`] accepts an optional [`colonia_common::triage_contract::TriageEngine`].
//! `colonia run` constructs [`colonia_common::openai_triage::OpenAiTriageEngine`]
//! when `OPENAI_API_KEY` is set and passes it through; otherwise it passes
//! `None` and NeedsProof candidates fail closed at the prover gate (same as
//! any other caller that omits an engine). Confirmed candidates never call
//! triage.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use colonia_common::scope::{ScopeError, ScopeToken, generate_dev_keypair};
use colonia_common::timestamp::{Duration, Timestamp};
use colonia_common::triage_contract::TriageEngine;
use colonia_common::validator_contract::{Candidate, TakeoverFingerprint};
use colonia_recon::{CrtShOptions, Recon};
use colonia_validator::{ServiceKind, VersionLookupCache};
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
        expires_at: Timestamp,
        now: Timestamp,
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
    let now = Timestamp::now();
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

/// One validator check that could not be completed for one host.
///
/// "No findings" only means something for checks that actually ran, so every
/// check that errored is reported here instead of only being logged.
#[derive(Debug, Clone, Serialize)]
pub struct IncompleteCheck {
    pub check: &'static str,
    pub host: String,
    pub error: String,
}

/// A candidate the validator raised but the prover did not sign, with the
/// reason: triage or sqlmap not configured, a negative verdict, or a live
/// re-check that failed. It is a suspicion, never a finding.
#[derive(Debug, Clone, Serialize)]
pub struct UnprovenCandidate {
    pub vuln_class: &'static str,
    pub target: String,
    pub reason: String,
}

/// The `run-summary.json` written to `--out` at the end of every
/// [`run_pipeline`] call: what was scanned, when, under which scope token,
/// and what was found.
///
/// `findings_by_class` stays a flat per-`VulnClass` count (Prompt 2.1:
/// the enum is the taxonomy). `findings_by_category` rolls those into
/// mechanism families so a 20-class run is still skimmable.
#[derive(Debug, Clone, Serialize)]
pub struct RunSummary {
    pub target: String,
    pub timestamp: Timestamp,
    pub scope_token_id: String,
    pub findings_by_class: BTreeMap<String, usize>,
    pub findings_by_category: BTreeMap<String, usize>,
    pub total_findings: usize,
    /// Checks that errored instead of completing (unreachable host, DNS or
    /// TLS failure, ...). See [`RunSummary::is_complete`].
    pub incomplete_checks: Vec<IncompleteCheck>,
    /// Candidates that were raised but not proven, and so are not counted in
    /// `total_findings`.
    pub unproven_candidates: Vec<UnprovenCandidate>,
    pub artifacts: Vec<ArtifactSummary>,
}

impl RunSummary {
    /// `true` only when every dispatched check ran to completion. When this
    /// is `false`, zero findings must not be read as "clean".
    pub fn is_complete(&self) -> bool {
        self.incomplete_checks.is_empty()
    }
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
/// API of its own (except whatever the optional `triage` engine does when
/// proving `NeedsProof` candidates).
///
/// `triage` is forwarded to [`colonia_prover::prove_sign_and_write`]. Pass
/// `Some` for a live (or test) [`TriageEngine`]; pass `None` to fail closed
/// on every `NeedsProof` candidate (except `SqlInjection`, which uses
/// `sqlmap` + active-exploitation auth instead).
///
/// `sqlmap` is forwarded for [`colonia_common::finding::VulnClass::SqlInjection`]
/// proving. Pass `None` to fail closed on SQLi candidates.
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
    triage: Option<&dyn TriageEngine>,
    sqlmap: Option<&colonia_prover::SqlmapApiConfig>,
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
    // One cache for the whole `colonia run` so repeating Server: banners
    // across hosts do not re-walk the curated CVE table (and so a future
    // live backend can share the same seam).
    let version_cache = VersionLookupCache::new();
    let mut confirmed_candidates = Vec::new();
    let mut incomplete_checks = Vec::new();
    for recon_result in &recon_results {
        collect_host_candidates(
            recon_result,
            token,
            http,
            fingerprints,
            &version_cache,
            &mut confirmed_candidates,
            &mut incomplete_checks,
        )
        .await;
    }
    // DNS hygiene is apex-scoped (SPF/DMARC live on the authorized domain
    // and `_dmarc.{domain}`), not per HTTP seed host. Uses recon's own
    // resolver so proof later sees the same TXT answers.
    append_check(
        "check_dns_hygiene",
        domain,
        colonia_validator::check_dns_hygiene(domain, recon.dns_resolver(), token).await,
        &mut confirmed_candidates,
        &mut incomplete_checks,
    );
    tracing::info!(
        candidates_out = confirmed_candidates.len(),
        incomplete_checks = incomplete_checks.len(),
        "stage 2/3 (validate): complete"
    );

    // ---- Stage 3: prove ------------------------------------------------
    tracing::info!(
        candidates_in = confirmed_candidates.len(),
        "stage 3/3 (prove): proving and signing candidates (NeedsProof gated by TriageEngine)"
    );
    let mut written = Vec::new();
    let mut unproven_candidates = Vec::new();
    for candidate in &confirmed_candidates {
        match colonia_prover::prove_sign_and_write(
            token,
            candidate,
            http,
            signing_key,
            output_dir,
            Some(recon.dns_resolver()),
            triage,
            sqlmap,
        )
        .await
        {
            Ok((artifact, json_path, sig_path)) => written.push((artifact, json_path, sig_path)),
            Err(err) => {
                tracing::warn!(
                    target = %candidate.finding_draft.target,
                    error = %err,
                    "failed to prove/sign/write this candidate; skipping it"
                );
                unproven_candidates.push(UnprovenCandidate {
                    vuln_class: candidate.finding_draft.vuln_class.name(),
                    target: candidate.finding_draft.target.clone(),
                    reason: format!("{err:#}"),
                });
            }
        }
    }
    tracing::info!(artifacts_out = written.len(), "stage 3/3 (prove): complete");

    // ---- Write run-summary.json -------------------------------------
    let mut findings_by_class: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings_by_category: BTreeMap<String, usize> = BTreeMap::new();
    let mut artifacts = Vec::with_capacity(written.len());
    for (artifact, json_path, sig_path) in &written {
        let class_name = artifact.finding.vuln_class.name();
        let category = artifact.finding.vuln_class.mechanism_family();
        *findings_by_class.entry(class_name.to_string()).or_insert(0) += 1;
        *findings_by_category
            .entry(category.to_string())
            .or_insert(0) += 1;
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
        timestamp: Timestamp::now(),
        scope_token_id: scope_token_id(token),
        findings_by_class,
        findings_by_category,
        total_findings: artifacts.len(),
        incomplete_checks,
        unproven_candidates,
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
// Per-host validator dispatch
// ---------------------------------------------------------------------

/// Run every mechanism that applies to `recon_result.host`. HTTP-shaped
/// checks are skipped on TLS/data-store ports so a GET against Redis or
/// HTTPS-only nginx cannot hang the pipeline; TLS is skipped on plain
/// HTTP ports so a 15s handshake timeout is not paid per HTTP seed.
///
/// Milestone 3 XSS, SSTI, and version-banner fingerprinting are all
/// **per-host** (same band as M2 HTTP checks): each host can reflect /
/// evaluate / advertise independently. Version fingerprinting is not
/// apex-scoped — unlike DNS hygiene — because `Server:` banners differ
/// per host (and even per port), not per authorized domain.
async fn collect_host_candidates(
    recon_result: &colonia_common::recon_contract::ReconResult,
    token: &ScopeToken,
    http: &reqwest::Client,
    fingerprints: &[TakeoverFingerprint],
    version_cache: &VersionLookupCache,
    out: &mut Vec<Candidate>,
    incomplete: &mut Vec<IncompleteCheck>,
) {
    let host = recon_result.host.as_str();
    let surface = scan_surface(host);

    if surface.http {
        if let Some(candidate) =
            colonia_validator::check_takeover(token, recon_result, fingerprints, http).await
        {
            out.push(candidate);
        }
        append_optional(
            "check_exposed_git",
            host,
            colonia_validator::check_exposed_git(host, http, token).await,
            out,
            incomplete,
        );
        append_check(
            "check_response_hygiene",
            host,
            colonia_validator::check_response_hygiene(host, http, token).await,
            out,
            incomplete,
        );
        append_check(
            "check_cors",
            host,
            colonia_validator::check_cors(host, http, token).await,
            out,
            incomplete,
        );
        append_check(
            "check_open_redirect",
            host,
            colonia_validator::check_open_redirect(host, http, token).await,
            out,
            incomplete,
        );
        append_check(
            "check_known_paths",
            host,
            colonia_validator::check_known_paths(
                host,
                http,
                token,
                colonia_validator::DEFAULT_PATH_FINGERPRINTS,
            )
            .await,
            out,
            incomplete,
        );
        append_check(
            "check_reflected_xss",
            host,
            colonia_validator::check_reflected_xss(host, http, token).await,
            out,
            incomplete,
        );
        append_check(
            "check_ssti",
            host,
            colonia_validator::check_ssti(host, http, token).await,
            out,
            incomplete,
        );
        append_check(
            "check_sql_injection_candidates",
            host,
            colonia_validator::check_sql_injection_candidates(host, http, token).await,
            out,
            incomplete,
        );
        append_check(
            "check_version_fingerprint",
            host,
            colonia_validator::check_version_fingerprint(host, http, token, version_cache).await,
            out,
            incomplete,
        );
    }

    if surface.tls {
        append_check(
            "check_tls_health",
            host,
            colonia_validator::check_tls_health(host, token).await,
            out,
            incomplete,
        );
    }

    for (bare_host, port, kind) in surface.unauth {
        append_optional(
            "check_unauthenticated_service",
            host,
            colonia_validator::check_unauthenticated_service(&bare_host, port, kind, token).await,
            out,
            incomplete,
        );
    }
}

fn append_check(
    check: &'static str,
    host: &str,
    result: anyhow::Result<Vec<Candidate>>,
    out: &mut Vec<Candidate>,
    incomplete: &mut Vec<IncompleteCheck>,
) {
    match result {
        Ok(candidates) => out.extend(candidates),
        Err(err) => {
            tracing::warn!(check, host, error = %err, "validator check failed for this host; skipping it");
            incomplete.push(IncompleteCheck {
                check,
                host: host.to_string(),
                error: format!("{err:#}"),
            });
        }
    }
}

fn append_optional(
    check: &'static str,
    host: &str,
    result: anyhow::Result<Option<Candidate>>,
    out: &mut Vec<Candidate>,
    incomplete: &mut Vec<IncompleteCheck>,
) {
    match result {
        Ok(Some(candidate)) => out.push(candidate),
        Ok(None) => {}
        Err(err) => {
            tracing::warn!(check, host, error = %err, "validator check failed for this host; skipping it");
            incomplete.push(IncompleteCheck {
                check,
                host: host.to_string(),
                error: format!("{err:#}"),
            });
        }
    }
}

struct ScanSurface {
    http: bool,
    tls: bool,
    unauth: Vec<(String, u16, ServiceKind)>,
}

/// Decide which mechanisms to point at `host` (`host` or `host:port`).
///
/// A production hostname with no port is probed as HTTP (implicit :80),
/// TLS (implicit :443), and the three default unauth data-store ports.
/// An explicit port selects a single surface so fixture seeds like
/// `localhost:8084` / `localhost:8543` / `localhost:6380` do not cross-talk.
fn scan_surface(host: &str) -> ScanSurface {
    match explicit_port(host) {
        None => ScanSurface {
            http: true,
            tls: true,
            unauth: vec![
                (host.to_string(), 6379, ServiceKind::Redis),
                (host.to_string(), 27017, ServiceKind::MongoDb),
                (host.to_string(), 9200, ServiceKind::Elasticsearch),
            ],
        },
        Some(80) | Some(8080..=8099) => ScanSurface {
            http: true,
            tls: false,
            unauth: Vec::new(),
        },
        Some(443) | Some(8443..=8599) => ScanSurface {
            http: false,
            tls: true,
            unauth: Vec::new(),
        },
        Some(port @ (6379 | 6380)) => ScanSurface {
            http: false,
            tls: false,
            unauth: vec![(bare_host(host).to_string(), port, ServiceKind::Redis)],
        },
        Some(port @ (27017 | 27018)) => ScanSurface {
            http: false,
            tls: false,
            unauth: vec![(bare_host(host).to_string(), port, ServiceKind::MongoDb)],
        },
        Some(port @ (9200 | 9201)) => ScanSurface {
            http: false,
            tls: false,
            unauth: vec![(
                bare_host(host).to_string(),
                port,
                ServiceKind::Elasticsearch,
            )],
        },
        Some(_) => ScanSurface {
            http: true,
            tls: false,
            unauth: Vec::new(),
        },
    }
}

fn explicit_port(host: &str) -> Option<u16> {
    let (name, port) = host.rsplit_once(':')?;
    if name.is_empty() || name.contains(']') {
        return None;
    }
    port.parse().ok()
}

fn bare_host(host: &str) -> &str {
    match explicit_port(host) {
        Some(_) => host.rsplit_once(':').map(|(n, _)| n).unwrap_or(host),
        None => host,
    }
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
    write_private_file(&key_path, hex::encode(signing_key.to_bytes()).as_bytes())?;

    let pub_path = out_dir.join("issuer.pub");
    std::fs::write(
        &pub_path,
        hex::encode(signing_key.verifying_key().to_bytes()),
    )?;

    Ok((key_path, pub_path))
}

/// Writes `contents` to `path` so that only the owner can read it (mode
/// `0600` on Unix), whether the file is new or already exists.
///
/// The file is created with the restrictive mode, and an existing file is
/// given that mode before any secret is written to it, so there is no moment
/// at which the key sits on disk readable by anyone else. The umask cannot
/// loosen it. On other platforms permissions are not set here: protect the
/// file with the directory's ACL.
fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // `mode` above only applies when the file is created; a key file that
        // already existed keeps its old (possibly loose) mode until this.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents)
}

/// Reads a 32-byte hex-encoded Ed25519 signing key seed from `path` --
/// the exact format [`keygen`] writes to `issuer.key`.
///
/// On Unix a key file that group or others can access (any of the `0o077`
/// bits) is refused, as `ssh` does with a private key, before its contents
/// are read. Fix with `chmod 600 <file>`. The check is made on the opened
/// file, so it cannot be raced by swapping the path. It is not made on other
/// platforms.
pub fn load_signing_key(path: &Path) -> anyhow::Result<SigningKey> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)
        .map_err(|e| anyhow::anyhow!("could not read signing key file {path:?}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file
            .metadata()
            .map_err(|e| anyhow::anyhow!("could not inspect signing key file {path:?}: {e}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "refusing to use signing key file {path:?}: its mode is {:04o}, so other users \
                 can read it. Restrict it with `chmod 600 {path:?}`.",
                mode & 0o7777
            );
        }
    }
    let mut hex_str = String::new();
    file.read_to_string(&mut hex_str)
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
///
/// `allow_active_exploitation` maps to the signed
/// `active_exploitation_authorized` field. Pass `true` only via the CLI's
/// explicit `--allow-active-exploitation` flag (or an equally deliberate
/// caller); default issuance must leave it `false`.
pub fn issue_scope(
    domain: &str,
    extra_domains: &[String],
    days: i64,
    signing_key: &SigningKey,
    allow_active_exploitation: bool,
) -> ScopeToken {
    let issued_at = Timestamp::now();
    let expires_at = issued_at + Duration::days(days);
    let mut domains = vec![domain.to_string(), format!("*.{domain}")];
    domains.extend(extra_domains.iter().cloned());
    ScopeToken::sign_new_with_active_exploitation(
        domains,
        issued_at,
        expires_at,
        allow_active_exploitation,
        signing_key,
    )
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
    fn a_failed_check_is_recorded_as_incomplete_not_silently_dropped() {
        let mut out = Vec::new();
        let mut incomplete = Vec::new();
        append_check(
            "check_cors",
            "example.com",
            Err(anyhow::anyhow!("connection refused").context("GET failed")),
            &mut out,
            &mut incomplete,
        );
        append_optional(
            "check_exposed_git",
            "example.com",
            Err(anyhow::anyhow!("timed out")),
            &mut out,
            &mut incomplete,
        );

        assert!(out.is_empty());
        assert_eq!(incomplete.len(), 2);
        assert_eq!(incomplete[0].check, "check_cors");
        assert_eq!(incomplete[0].host, "example.com");
        assert_eq!(incomplete[0].error, "GET failed: connection refused");
        assert_eq!(incomplete[1].check, "check_exposed_git");
    }

    #[test]
    fn a_completed_check_with_no_findings_is_not_incomplete() {
        let mut out = Vec::new();
        let mut incomplete = Vec::new();
        append_check(
            "check_cors",
            "example.com",
            Ok(Vec::new()),
            &mut out,
            &mut incomplete,
        );
        append_optional(
            "check_exposed_git",
            "example.com",
            Ok(None),
            &mut out,
            &mut incomplete,
        );
        assert!(out.is_empty());
        assert!(incomplete.is_empty());
    }

    /// The regression this type exists for: a target with nothing listening
    /// used to produce a summary indistinguishable from a clean one.
    #[tokio::test]
    async fn an_unreachable_target_is_incomplete_not_clean() {
        use colonia_common::recon_contract::FakeDnsResolve;

        // Bind, read the port, drop: nothing listens on it afterwards.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let host = format!("localhost:{port}");
        let signing_key = generate_dev_keypair();
        let token = issue_scope(
            "colonia.test",
            std::slice::from_ref(&host),
            1,
            &signing_key,
            false,
        );
        let http =
            colonia_validator::scoped_client(&token, std::time::Duration::from_secs(2)).unwrap();
        let recon = Recon::new(Box::new(FakeDnsResolve::new()), http.clone());
        let out_dir = unique_temp_dir("unreachable");

        let summary = run_pipeline(
            &token,
            "colonia.test",
            &recon,
            &http,
            colonia_validator::DEFAULT_FINGERPRINTS,
            &signing_key,
            &out_dir,
            &CrtShOptions::default(),
            std::slice::from_ref(&host),
            true,
            None,
            None,
        )
        .await
        .unwrap();

        assert!(!summary.is_complete());
        assert!(
            summary
                .incomplete_checks
                .iter()
                .any(|c| c.check == "check_response_hygiene" && c.host == host),
            "got {:?}",
            summary.incomplete_checks
        );
        let on_disk: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(out_dir.join("run-summary.json")).unwrap(),
        )
        .unwrap();
        assert!(!on_disk["incomplete_checks"].as_array().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn load_and_verify_accepts_a_valid_unexpired_token() {
        let signing_key = generate_dev_keypair();
        let token = ScopeToken::sign_new(
            vec!["example.com".to_string()],
            Timestamp::now(),
            Timestamp::now() + Duration::hours(1),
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
            Timestamp::now(),
            Timestamp::now() + Duration::hours(1),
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
            Timestamp::now() - Duration::hours(2),
            Timestamp::now() - Duration::hours(1),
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

    #[cfg(unix)]
    mod key_file_permissions {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        fn mode_of(path: &Path) -> u32 {
            std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
        }

        #[test]
        fn keygen_writes_the_signing_key_readable_by_its_owner_only() {
            let dir = unique_temp_dir("keygen-mode");
            let (key_path, _pub_path) = keygen(&dir).unwrap();
            assert_eq!(mode_of(&key_path), 0o600);
            std::fs::remove_dir_all(&dir).ok();
        }

        #[test]
        fn keygen_tightens_an_existing_loose_key_file_before_writing_to_it() {
            let dir = unique_temp_dir("keygen-existing");
            std::fs::create_dir_all(&dir).unwrap();
            let key_path = dir.join("issuer.key");
            std::fs::write(&key_path, "old contents").unwrap();
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();

            keygen(&dir).unwrap();

            assert_eq!(mode_of(&key_path), 0o600);
            assert_ne!(std::fs::read_to_string(&key_path).unwrap(), "old contents");
            load_signing_key(&key_path).expect("the regenerated key must load");
            std::fs::remove_dir_all(&dir).ok();
        }

        #[test]
        fn a_key_file_others_can_access_is_refused_without_reading_it() {
            let dir = unique_temp_dir("load-loose");
            let (key_path, _) = keygen(&dir).unwrap();
            let secret = std::fs::read_to_string(&key_path).unwrap();

            for loose in [0o640, 0o644, 0o604, 0o660, 0o666, 0o701] {
                std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(loose))
                    .unwrap();
                let err = load_signing_key(&key_path)
                    .expect_err(&format!("mode {loose:04o} must be refused"))
                    .to_string();
                assert!(err.contains("chmod 600"), "no remedy in: {err}");
                assert!(
                    !err.contains(&secret),
                    "the error must not echo the key: {err}"
                );
            }
            std::fs::remove_dir_all(&dir).ok();
        }

        #[test]
        fn an_owner_only_key_file_loads_whether_read_write_or_read_only() {
            let dir = unique_temp_dir("load-tight");
            let (key_path, _) = keygen(&dir).unwrap();
            for tight in [0o600, 0o400] {
                std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(tight))
                    .unwrap();
                load_signing_key(&key_path)
                    .unwrap_or_else(|e| panic!("mode {tight:04o} must load: {e}"));
            }
            std::fs::remove_dir_all(&dir).ok();
        }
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
            false,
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
    fn issue_scope_active_exploitation_flag_is_off_by_default_and_on_when_requested() {
        let signing_key = generate_dev_keypair();
        let passive = issue_scope("example.com", &[], 1, &signing_key, false);
        assert!(!passive.active_exploitation_authorized);
        assert!(matches!(
            colonia_common::scope::assert_active_exploitation_authorized(&passive),
            Err(colonia_common::scope::ScopeError::ActiveExploitationNotAuthorized)
        ));

        let active = issue_scope("example.com", &[], 1, &signing_key, true);
        assert!(active.active_exploitation_authorized);
        assert!(colonia_common::scope::assert_active_exploitation_authorized(&active).is_ok());
    }

    #[test]
    fn issue_scope_respects_the_requested_expiry_in_days() {
        let signing_key = generate_dev_keypair();
        let token = issue_scope("example.com", &[], 7, &signing_key, false);
        let expected_expiry = token.issued_at + Duration::days(7);
        // Allow a small slop for wall-clock time elapsed during the test.
        let diff = (token.expires_at - expected_expiry).whole_seconds().abs();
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
            Timestamp::now(),
            Timestamp::now() + Duration::hours(1),
            &signing_key,
        );
        let token_b = ScopeToken::sign_new(
            vec!["b.example.com".to_string()],
            Timestamp::now(),
            Timestamp::now() + Duration::hours(1),
            &signing_key,
        );

        assert_eq!(scope_token_id(&token_a), scope_token_id(&token_a));
        assert_ne!(scope_token_id(&token_a), scope_token_id(&token_b));
    }

    #[test]
    fn scan_surface_splits_http_tls_and_datastore_ports() {
        let http = scan_surface("localhost:8084");
        assert!(http.http && !http.tls && http.unauth.is_empty());

        let tls = scan_surface("localhost:8543");
        assert!(!tls.http && tls.tls && tls.unauth.is_empty());

        let redis = scan_surface("localhost:6380");
        assert!(!redis.http && !redis.tls);
        assert_eq!(redis.unauth.len(), 1);
        assert_eq!(redis.unauth[0].0, "localhost");
        assert_eq!(redis.unauth[0].1, 6380);
        assert_eq!(redis.unauth[0].2, ServiceKind::Redis);

        let production = scan_surface("app.example.com");
        assert!(production.http && production.tls);
        assert_eq!(production.unauth.len(), 3);
    }
}
