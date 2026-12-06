//! `colonia-prover`: turns a `colonia_common::validator_contract::Candidate`
//! into a signed `colonia_common::artifact::SignedArtifact`, and writes it
//! to disk as a portable, independently verifiable pair of files.
//!
//! Proof paths:
//! - [`git_walk::walk_exposed_git`] for `ExposedGit`: a minimal, bounded
//!   walk of the exposed `.git` directory down to one blob's real content.
//! - [`takeover_proof::prove_takeover`] for `SubdomainTakeover`: a
//!   **read-only** live re-confirmation of the CNAME chain plus a matching
//!   HTTP response body. It never claims or registers anything.
//! - [`single_exchange::prove_single_exchange`] for Milestone 2 and Milestone 3
//!   single-exchange classes: one live confirming exchange (HTTP →
//!   `HttpReplayProof`, DNS/TLS/TCP → `RawExchangeProof`), re-issued at
//!   proof time. Milestone 3 XSS/SSTI follow the same "classify THIS
//!   exchange, then sign those bytes" discipline as M2 CORS/redirect/paths.
//!   `VulnerableSoftwareVersion` re-confirms the live banner into a
//!   `RawExchangeProof` (not `HttpReplayProof`) and records CVE IDs as
//!   matched at detection time (see that proof path's docs).
//!
//! # Val B triage gate
//! Before any class-specific prover runs, [`prove_and_sign`] inspects
//! [`Confidence`]. `Confirmed` proceeds unchanged. `NeedsProof` requires a
//! configured [`TriageEngine`]: `confirmed=true` continues into the normal
//! live re-confirmation path; `confirmed=false` or a triage `Err` refuses to
//! sign with **distinct** reasons (rejected vs unreachable). Verdict
//! `reasoning` / `model` are tracing-only — never written into `Evidence` or
//! [`SignedArtifact`].
//!
//! **Exception — `VulnClass::SqlInjection`:** NeedsProof is gated by
//! [`sqlmap_gate`] (sqlmap + `assert_active_exploitation_authorized`), not
//! by TriageEngine. sqlmap is the authority on injectability.
//!
//! Each class-specific entry (`walk_exposed_git`, `prove_takeover`,
//! `prove_single_exchange` / `_with_dns`, [`sqlmap_gate::run_sqlmap_scan`])
//! also refuses ungated calls on its own — defense in depth if someone
//! calls those functions directly.
//!
//! Milestone 1 paths are otherwise untouched by the M2/M3 extensions.
//!
//! # Contract reminder
//! Every proof path takes `&colonia_common::scope::ScopeToken` and calls
//! `colonia_common::scope::assert_in_scope` before any network request.
//! See `crates/colonia-common/CONTRACT.md`. `EvmForkProof` is a later
//! milestone and is deliberately not stubbed out here.

#![cfg_attr(test, allow(clippy::disallowed_methods))] // tests talk to local mock servers

pub mod git_walk;
pub mod single_exchange;
pub mod sqlmap_gate;
pub mod takeover_proof;

pub use single_exchange::{prove_single_exchange, prove_single_exchange_with_dns};
pub use sqlmap_gate::{
    DEFAULT_MAX_POLL_ATTEMPTS, DEFAULT_POLL_INTERVAL, SQLMAP_NOT_INJECTABLE_PREFIX,
    SQLMAP_PROVE_LEVEL, SQLMAP_STOP_UNCONFIRMED_PREFIX, SQLMAP_UNREACHABLE_PREFIX, SqlmapApiConfig,
    prove_sql_injection, run_sqlmap_scan,
};

use anyhow::{Context, Result, bail};
use colonia_common::artifact::SignedArtifact;
use colonia_common::finding::VulnClass;
use colonia_common::recon_contract::DnsResolve;
use colonia_common::scope::ScopeToken;
use colonia_common::triage_contract::{TriageContext, TriageEngine};
use colonia_common::validator_contract::{Candidate, Confidence};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::path::{Path, PathBuf};

/// Stable error prefixes for the Val B triage gate (tests and logs match these).
pub const TRIAGE_REJECTED_PREFIX: &str = "triage rejected:";
pub const TRIAGE_UNREACHABLE_PREFIX: &str = "triage unreachable:";
pub const TRIAGE_ENGINE_REQUIRED_PREFIX: &str = "triage engine required:";

/// Builds and signs a [`SignedArtifact`] for `candidate`, dispatching to
/// the proof path for its [`VulnClass`].
///
/// Calls `assert_in_scope` (inside the chosen proof path) before any
/// network request -- there is no dispatch branch here that reaches the
/// network before that check.
///
/// `dns` is required for [`VulnClass::WeakDnsHygiene`]. The CLI passes
/// recon's own resolver so proof TXT lookups cannot diverge from
/// validation. Other callers (and tests that do not prove DNS) pass
/// `None`, which falls back to a system [`colonia_recon::HickoryResolve`].
///
/// `triage` is required when `candidate.confidence` is
/// [`Confidence::NeedsProof`] for classes other than
/// [`VulnClass::SqlInjection`]. SqlInjection NeedsProof is gated by
/// `sqlmap` + active-exploitation auth instead. `Confirmed` candidates
/// ignore triage.
///
/// `sqlmap` is required for [`VulnClass::SqlInjection`]; other classes
/// ignore it.
#[allow(clippy::too_many_arguments)]
pub async fn prove_and_sign(
    token: &ScopeToken,
    candidate: &Candidate,
    http: &reqwest::Client,
    signing_key: &SigningKey,
    dns: Option<&dyn DnsResolve>,
    triage: Option<&dyn TriageEngine>,
    sqlmap: Option<&SqlmapApiConfig>,
) -> Result<SignedArtifact> {
    gate_needs_proof_via_triage(candidate, triage).await?;

    // After triage clears NeedsProof, class-specific provers see Confirmed so
    // a direct call with NeedsProof on walk_exposed_git / prove_takeover /
    // prove_single_exchange cannot succeed as a back door.
    // Confidence is not part of SignedArtifact — only finding_draft is signed.
    // SqlInjection keeps NeedsProof through dispatch: sqlmap_gate is the
    // authority, and forcing Confirmed would only obscure that.
    let candidate = match candidate.confidence {
        Confidence::NeedsProof if candidate.finding_draft.vuln_class != VulnClass::SqlInjection => {
            let mut cleared = candidate.clone();
            cleared.confidence = Confidence::Confirmed;
            cleared
        }
        _ => candidate.clone(),
    };
    let candidate = &candidate;

    match candidate.finding_draft.vuln_class {
        VulnClass::ExposedGit => {
            let walk = git_walk::walk_exposed_git(token, candidate, http).await?;
            let proof = walk.into_proof();
            Ok(SignedArtifact::sign(
                candidate.finding_draft.clone(),
                &proof,
                signing_key,
            ))
        }
        VulnClass::SubdomainTakeover => {
            let proof = takeover_proof::prove_takeover(token, candidate, http).await?;
            Ok(SignedArtifact::sign(
                candidate.finding_draft.clone(),
                &proof,
                signing_key,
            ))
        }
        VulnClass::WeakDnsHygiene => {
            if let Some(resolver) = dns {
                single_exchange::prove_single_exchange_with_dns(
                    candidate,
                    http,
                    token,
                    signing_key,
                    resolver,
                )
                .await
            } else {
                let resolver = colonia_recon::HickoryResolve::from_system_config()
                    .context("building system DNS resolver for WeakDnsHygiene proof")?;
                single_exchange::prove_single_exchange_with_dns(
                    candidate,
                    http,
                    token,
                    signing_key,
                    &resolver,
                )
                .await
            }
        }
        VulnClass::MissingSecurityHeaders
        | VulnClass::InsecureCookie
        | VulnClass::CorsMisconfiguration
        | VulnClass::ClickjackingExposure
        | VulnClass::OpenRedirect
        | VulnClass::ExposedSecretFile
        | VulnClass::ExposedBackupFile
        | VulnClass::ExposedAdminPanel
        | VulnClass::ExposedApiDocumentation
        | VulnClass::DirectoryListingEnabled
        | VulnClass::WeakTlsConfiguration
        | VulnClass::UnauthenticatedNetworkService
        // Passive B NeedsProof classes (ReflectedXss / ExposedSecretFile / …)
        // reach here only after `gate_needs_proof_via_triage` cleared them.
        // They never enter `sqlmap_gate` — that arm is SqlInjection-only.
        | VulnClass::ReflectedXss
        | VulnClass::ServerSideTemplateInjection
        | VulnClass::VulnerableSoftwareVersion => {
            single_exchange::prove_single_exchange(candidate, http, token, signing_key).await
        }
        // Active-exploitation path: SqlInjection never shares this arm with
        // TriageEngine-gated classes, and never falls into single_exchange.
        VulnClass::SqlInjection => {
            let api = sqlmap.ok_or_else(|| {
                anyhow::anyhow!(
                    "{SQLMAP_UNREACHABLE_PREFIX} SqlInjection proving requires a \
                     configured SqlmapApiConfig (SQLMAP_API_USERNAME / \
                     SQLMAP_API_PASSWORD); refusing to call sqlmap"
                )
            })?;
            sqlmap_gate::prove_sql_injection(token, candidate, http, signing_key, api).await
        }
    }
}

/// Val B central rule: triage decides whether to *proceed*, never becomes
/// the proof. Fail closed on reject or engine error — distinct reasons.
async fn gate_needs_proof_via_triage(
    candidate: &Candidate,
    triage: Option<&dyn TriageEngine>,
) -> Result<()> {
    if candidate.confidence != Confidence::NeedsProof {
        return Ok(());
    }

    // SqlInjection NeedsProof is confirmed by sqlmap under active-exploitation
    // auth — not by the LLM TriageEngine (candidates have no triage_context).
    if sqlmap_gate::sql_injection_skips_triage(candidate) {
        return Ok(());
    }

    let engine = triage.ok_or_else(|| {
        anyhow::anyhow!(
            "{TRIAGE_ENGINE_REQUIRED_PREFIX} NeedsProof candidate cannot be signed without a TriageEngine (fail closed)"
        )
    })?;

    let triage_value = candidate
        .finding_draft
        .evidence
        .extra
        .get("triage_context")
        .cloned()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "NeedsProof candidate missing evidence.extra.triage_context; refusing to sign"
            )
        })?;
    let ctx: TriageContext = serde_json::from_value(triage_value).context(
        "NeedsProof evidence.extra.triage_context failed to deserialize as TriageContext",
    )?;

    let verdict = match engine.triage(&ctx).await {
        Ok(verdict) => verdict,
        Err(err) => {
            tracing::warn!(
                target = %candidate.finding_draft.target,
                vuln_class = ?candidate.finding_draft.vuln_class,
                error = %err,
                "triage unreachable; refusing to sign NeedsProof candidate (fail closed)"
            );
            bail!(
                "{TRIAGE_UNREACHABLE_PREFIX} TriageEngine error while gating NeedsProof candidate: {err}"
            );
        }
    };

    // Audit-only: reasoning/model never enter Evidence or SignedArtifact.
    tracing::info!(
        target = %candidate.finding_draft.target,
        vuln_class = ?candidate.finding_draft.vuln_class,
        confirmed = verdict.confirmed,
        model = %verdict.model,
        reasoning = %verdict.reasoning,
        "triage verdict (audit only; not written into Evidence/SignedArtifact)"
    );

    if !verdict.confirmed {
        bail!(
            "{TRIAGE_REJECTED_PREFIX} TriageEngine returned confirmed=false for NeedsProof candidate (model={})",
            verdict.model
        );
    }
    Ok(())
}

/// Writes `artifact` to `dir` as two files:
/// - `artifact-{finding_id}.json`: the full [`SignedArtifact`], JSON-encoded.
/// - `artifact-{finding_id}.sig`: a **detached** Ed25519 signature (hex-encoded)
///   over the exact bytes of the `.json` file, by the same `signing_key`
///   that produced the artifact's internal signature.
///
/// # Why a detached signature on top of the artifact's own internal one
/// [`SignedArtifact`] is already self-contained -- `.verify()` checks its
/// own `evidence_sha256` and `signature` fields without needing anything
/// else. The detached `.sig` file is a second, independent, and much
/// simpler check on top of that: "were the exact bytes of this JSON file,
/// as a file, modified since it was written?" -- verifiable generically
/// (e.g. from a shell script with `openssl` or any Ed25519 tool) without
/// having to understand `SignedArtifact`'s internal shape at all. This
/// matters for an evidentiary artifact that may need to be handed to a
/// third party who does not run this codebase.
pub fn write_artifact_files(
    artifact: &SignedArtifact,
    dir: &Path,
    signing_key: &SigningKey,
) -> Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("failed to create artifact output directory {dir:?}"))?;

    let json = artifact
        .to_json()
        .context("failed to serialize artifact to JSON")?;
    let json_path = dir.join(format!("artifact-{}.json", artifact.finding.id));
    std::fs::write(&json_path, json.as_bytes())
        .with_context(|| format!("failed to write {json_path:?}"))?;

    let detached_signature = signing_key.sign(json.as_bytes());
    let sig_path = dir.join(format!("artifact-{}.sig", artifact.finding.id));
    std::fs::write(&sig_path, hex::encode(detached_signature.to_bytes()))
        .with_context(|| format!("failed to write {sig_path:?}"))?;

    Ok((json_path, sig_path))
}

/// Reads `json_path` and `sig_path` back and verifies **both** signatures:
/// the artifact's own internal `evidence_sha256`/`signature`
/// ([`SignedArtifact::verify`]), and the detached `.sig` file's signature
/// over the raw `.json` file bytes. Returns the parsed, verified artifact
/// only if both checks pass -- any tampering with either file, or a
/// mismatch between them, is a hard error, never a partial or "best
/// effort" success.
pub fn read_and_verify_artifact_files(json_path: &Path, sig_path: &Path) -> Result<SignedArtifact> {
    let json_bytes =
        std::fs::read(json_path).with_context(|| format!("failed to read {json_path:?}"))?;
    let artifact = SignedArtifact::from_json(
        std::str::from_utf8(&json_bytes).context("artifact JSON file is not valid UTF-8")?,
    )
    .with_context(|| format!("failed to parse {json_path:?} as a SignedArtifact"))?;
    artifact.verify().with_context(|| {
        format!("{json_path:?}'s internal evidence hash/signature failed verification")
    })?;

    let sig_hex = std::fs::read_to_string(sig_path)
        .with_context(|| format!("failed to read {sig_path:?}"))?;
    let sig_bytes = hex::decode(sig_hex.trim())
        .with_context(|| format!("{sig_path:?} does not contain valid hex"))?;
    let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|bytes: Vec<u8>| {
        anyhow::anyhow!(
            "{sig_path:?} does not contain a 64-byte Ed25519 signature (got {} bytes)",
            bytes.len()
        )
    })?;
    let signature = Signature::from_bytes(&sig_array);
    let verifying_key = VerifyingKey::from_bytes(&artifact.signer_pubkey).map_err(|_| {
        anyhow::anyhow!("artifact's signer_pubkey is not a valid Ed25519 public key")
    })?;
    verifying_key
        .verify_strict(&json_bytes, &signature)
        .with_context(|| format!("{sig_path:?}'s detached signature does not verify over {json_path:?}'s current bytes"))?;

    Ok(artifact)
}

/// Convenience wrapper: proves `candidate`, signs it, and writes both
/// artifact files in one call.
///
/// `dns`, `triage`, and `sqlmap` are forwarded to [`prove_and_sign`].
#[allow(clippy::too_many_arguments)]
pub async fn prove_sign_and_write(
    token: &ScopeToken,
    candidate: &Candidate,
    http: &reqwest::Client,
    signing_key: &SigningKey,
    output_dir: &Path,
    dns: Option<&dyn DnsResolve>,
    triage: Option<&dyn TriageEngine>,
    sqlmap: Option<&SqlmapApiConfig>,
) -> Result<(SignedArtifact, PathBuf, PathBuf)> {
    let artifact = prove_and_sign(token, candidate, http, signing_key, dns, triage, sqlmap).await?;
    let (json_path, sig_path) = write_artifact_files(&artifact, output_dir, signing_key)?;
    Ok((artifact, json_path, sig_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::finding::{Evidence, Finding, Severity};
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::{Duration, Timestamp};
    use colonia_common::validator_contract::Confidence;
    use sha2::Digest;
    use std::io::Read;
    use uuid::Uuid;

    // Opts in to the relaxed address policy: these tests talk to loopback mock
    // servers and fixtures. The default policy is tested in `colonia_common`.
    fn token_for(domains: Vec<&str>) -> ScopeToken {
        let signing_key = generate_dev_keypair();
        let issued_at = Timestamp::now();
        let expires_at = issued_at + Duration::hours(1);
        ScopeToken::sign_new(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            &signing_key,
        )
        .with_address_policy(colonia_common::net_policy::AddressPolicy::AllowPrivate)
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("colonia-prover-test-{label}-{}", Uuid::new_v4()))
    }

    fn sample_takeover_candidate(host: &str) -> Candidate {
        Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: host.to_string(),
                vuln_class: VulnClass::SubdomainTakeover,
                severity: Severity::High,
                discovered_at: Timestamp::now(),
                evidence: Evidence {
                    raw_request: None,
                    raw_response: None,
                    extra: serde_json::json!({
                        "cname_chain": ["some-user.github.io"],
                        "matched_body_signature": "There isn't a GitHub Pages site here.",
                    }),
                },
            },
            confidence: Confidence::Confirmed,
        }
    }

    /// Builds a `SignedArtifact` without going through a live proof --
    /// this test only needs *some* valid artifact to write, tamper with,
    /// and re-verify.
    fn sample_signed_artifact(signing_key: &SigningKey) -> SignedArtifact {
        use colonia_common::proof::HttpReplayProof;
        let finding = Finding {
            id: Uuid::new_v4(),
            target: "git-exposed.colonia.test".to_string(),
            vuln_class: VulnClass::ExposedGit,
            severity: Severity::Critical,
            discovered_at: Timestamp::now(),
            evidence: Evidence::default(),
        };
        let proof = HttpReplayProof {
            request: "GET /.git/HEAD HTTP/1.1".to_string(),
            response: "ref: refs/heads/master".to_string(),
        };
        SignedArtifact::sign(finding, &proof, signing_key)
    }

    #[test]
    fn writes_and_reads_back_a_verified_artifact() {
        let dir = unique_temp_dir("roundtrip");
        let signing_key = generate_dev_keypair();
        let artifact = sample_signed_artifact(&signing_key);

        let (json_path, sig_path) =
            write_artifact_files(&artifact, &dir, &signing_key).expect("writing must succeed");
        assert!(json_path.exists());
        assert!(sig_path.exists());
        assert!(
            json_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("artifact-")
        );
        assert!(
            json_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".json")
        );
        assert!(
            sig_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(".sig")
        );

        let verified = read_and_verify_artifact_files(&json_path, &sig_path)
            .expect("a freshly written artifact must verify");
        assert_eq!(verified.finding.id, artifact.finding.id);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn flipping_one_byte_in_a_saved_artifact_fails_verification() {
        let dir = unique_temp_dir("tamper");
        let signing_key = generate_dev_keypair();
        let artifact = sample_signed_artifact(&signing_key);
        let (json_path, sig_path) =
            write_artifact_files(&artifact, &dir, &signing_key).expect("writing must succeed");

        // Simulate tampering with the artifact at rest: load it back,
        // flip one evidence byte, and overwrite *only* the .json file
        // with the corrupted content. The .sig sidecar is left exactly as
        // it was written -- it signed the *original* bytes, and an
        // attacker/corruption event that can edit the .json file cannot
        // also forge a new, matching .sig without the private key.
        let original_json = std::fs::read_to_string(&json_path).unwrap();
        let mut tampered = SignedArtifact::from_json(&original_json).unwrap();
        tampered.proof_evidence[0] ^= 0xFF;
        let tampered_json = tampered.to_json().unwrap();
        assert_ne!(
            tampered_json, original_json,
            "sanity check: tampering must actually change the file's bytes"
        );
        std::fs::write(&json_path, tampered_json).unwrap();

        let result = read_and_verify_artifact_files(&json_path, &sig_path);
        assert!(
            result.is_err(),
            "a tampered saved artifact must fail verification, not be silently accepted"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn internal_verify_alone_does_not_catch_tampering_with_finding_metadata() {
        // This is the concrete, empirical case for why `colonia-verify`
        // (and anything else consuming a persisted artifact) must check
        // *both* the artifact's internal signature and the detached
        // `.sig` file, not just call `SignedArtifact::verify()`. See the
        // "What `signature` covers" section on `SignedArtifact`'s doc
        // comment and `colonia-common/CONTRACT.md` for the full
        // explanation: `signature` is computed over `evidence_sha256`
        // only, so it says nothing about `finding` at all.
        let dir = unique_temp_dir("finding-tamper");
        let signing_key = generate_dev_keypair();
        let artifact = sample_signed_artifact(&signing_key);
        assert_eq!(
            artifact.finding.severity,
            Severity::Critical,
            "sanity check on the fixture"
        );
        let (json_path, sig_path) =
            write_artifact_files(&artifact, &dir, &signing_key).expect("writing must succeed");

        // Tamper with `finding` only -- leave proof_evidence/evidence_sha256/
        // signature/signer_pubkey completely untouched.
        let mut tampered =
            SignedArtifact::from_json(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
        tampered.finding.severity = Severity::Low;
        std::fs::write(&json_path, tampered.to_json().unwrap()).unwrap();

        // The internal check alone is fooled: it never looked at `finding`
        // in the first place, so this must genuinely return Ok(()) here --
        // that's the whole point being demonstrated, not a bug.
        tampered
            .verify()
            .expect("SignedArtifact::verify() does not cover `finding` by design -- this must succeed even though `finding` was tampered with");

        // The combined check this crate provides catches it, because the
        // detached signature covers the whole file, `finding` included.
        let result = read_and_verify_artifact_files(&json_path, &sig_path);
        assert!(
            result.is_err(),
            "read_and_verify_artifact_files must catch `finding` tampering that SignedArtifact::verify() alone misses"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn flipping_one_byte_of_the_raw_json_file_also_fails_verification() {
        // Complementary to the test above: tamper with the raw file bytes
        // directly (not via re-serializing a modified struct), proving the
        // detached-signature check alone also catches at-rest corruption
        // even in the case where the corrupted bytes happen to still
        // parse as valid (but different) JSON.
        let dir = unique_temp_dir("raw-tamper");
        let signing_key = generate_dev_keypair();
        let artifact = sample_signed_artifact(&signing_key);
        let (json_path, sig_path) =
            write_artifact_files(&artifact, &dir, &signing_key).expect("writing must succeed");

        let mut bytes = std::fs::read(&json_path).unwrap();
        let flip_at = bytes.len() / 2;
        bytes[flip_at] ^= 0xFF;
        std::fs::write(&json_path, &bytes).unwrap();

        let result = read_and_verify_artifact_files(&json_path, &sig_path);
        assert!(
            result.is_err(),
            "corrupting raw bytes of a saved artifact file must fail verification"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn takeover_dispatch_out_of_scope_is_rejected() {
        let token = token_for(vec!["totally-different.example.com"]);
        let http = reqwest::Client::new();
        let signing_key = generate_dev_keypair();
        let candidate = sample_takeover_candidate("some-host.example.com");

        let result =
            prove_and_sign(&token, &candidate, &http, &signing_key, None, None, None).await;
        assert!(
            result.is_err(),
            "prove_and_sign must reject an out-of-scope candidate"
        );
    }

    // ---- Val B triage gate (NeedsProof) --------------------------------

    fn needs_proof_secret_candidate(host: &str, path: &str, body: &str) -> Candidate {
        use colonia_common::triage_contract::TriageContext;
        use serde_json::json;

        let triage_context = TriageContext {
            vuln_class: VulnClass::ExposedSecretFile,
            untrusted_snippet: "API_KEY=your-key-here".into(),
            technical_signal: json!({
                "fingerprint": "dotenv_assignment",
                "path": path,
                "ambiguity": "placeholder_value",
            }),
            hint: Some("placeholder for gate test".into()),
        };
        Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: host.to_string(),
                vuln_class: VulnClass::ExposedSecretFile,
                severity: Severity::Critical,
                discovered_at: Timestamp::now(),
                evidence: Evidence {
                    raw_request: Some(format!("GET http://{host}{path}")),
                    raw_response: Some(body.to_string()),
                    extra: json!({
                        "path": path,
                        "service_name": "dotenv-ambiguous-placeholder",
                        "http_status": 200,
                        "triage_context": triage_context,
                        "untrusted_snippet": "API_KEY=your-key-here",
                    }),
                },
            },
            confidence: Confidence::NeedsProof,
        }
    }

    #[tokio::test]
    async fn needs_proof_triage_confirmed_proceeds_to_signed_artifact() {
        use colonia_common::triage_contract::FakeTriageEngine;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Unique strings so absence from artifact bytes is an unambiguous proof
        // of the B1 hard rule (not a lucky miss of a common substring).
        const TRIAGE_REASONING: &str = "UNIQUE-TRIAGE-REASONING-colonia-b1-audit-token-7f3a";
        const TRIAGE_MODEL: &str = "UNIQUE-TRIAGE-MODEL-colonia-b1-audit-token-9c2e";

        let body = include_str!("../../../fixtures/secret-ambiguous/env-placeholder");
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/env-placeholder"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .expect(1..)
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = reqwest::Client::new();
        let signing_key = generate_dev_keypair();
        let candidate = needs_proof_secret_candidate(&host, "/env-placeholder", body);
        let engine = FakeTriageEngine::new(true, TRIAGE_REASONING).with_model(TRIAGE_MODEL);

        let artifact = prove_and_sign(
            &token,
            &candidate,
            &http,
            &signing_key,
            None,
            Some(&engine),
            None,
        )
        .await
        .expect("NeedsProof + triage confirmed=true must proceed to live prove-and-sign");
        artifact.verify().expect("signed artifact must verify");
        assert_eq!(artifact.finding.vuln_class, VulnClass::ExposedSecretFile);

        // B1 hard rule on the actual artifact bytes: verdict reasoning/model
        // must not appear in proof_evidence or finding.evidence.
        let proof_text = String::from_utf8_lossy(&artifact.proof_evidence);
        assert!(
            !proof_text.contains(TRIAGE_REASONING),
            "triage reasoning must not appear in proof_evidence:\n{proof_text}"
        );
        assert!(
            !proof_text.contains(TRIAGE_MODEL),
            "triage model must not appear in proof_evidence:\n{proof_text}"
        );
        let evidence_json =
            serde_json::to_string(&artifact.finding.evidence).expect("serialize evidence");
        assert!(
            !evidence_json.contains(TRIAGE_REASONING),
            "triage reasoning must not appear in finding.evidence:\n{evidence_json}"
        );
        assert!(
            !evidence_json.contains(TRIAGE_MODEL),
            "triage model must not appear in finding.evidence:\n{evidence_json}"
        );
        // Live re-confirmation: proof must contain the live re-fetched body,
        // not merely detection-time packaging.
        assert!(
            proof_text.contains("your-key-here") || proof_text.contains("API_KEY="),
            "live known-path proof must embed the re-fetched dotenv body signal"
        );
    }

    #[tokio::test]
    async fn needs_proof_triage_confirmed_still_requires_live_reconfirmation() {
        use colonia_common::triage_contract::FakeTriageEngine;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Detection-time body was valid dotenv; live response is not —
        // triage confirm must NOT exempt from live fingerprint re-check.
        let detection_body = include_str!("../../../fixtures/secret-ambiguous/env-placeholder");
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/env-placeholder"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not a dotenv anymore"))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = reqwest::Client::new();
        let signing_key = generate_dev_keypair();
        let candidate = needs_proof_secret_candidate(&host, "/env-placeholder", detection_body);
        let engine = FakeTriageEngine::always_confirm();

        let err = prove_and_sign(
            &token,
            &candidate,
            &http,
            &signing_key,
            None,
            Some(&engine),
            None,
        )
        .await
        .expect_err("triage confirm must still fail when live exchange no longer matches");
        let msg = err.to_string();
        assert!(
            msg.contains("no longer confirms") || msg.contains("refusing to sign"),
            "must refuse after failed live re-confirmation, got: {msg}"
        );
        assert!(
            !msg.contains(TRIAGE_REJECTED_PREFIX),
            "live-reconfirm failure is not a triage reject, got: {msg}"
        );
    }

    #[tokio::test]
    async fn needs_proof_cannot_bypass_gate_via_prove_single_exchange() {
        // Call prove_single_exchange directly — bypass prove_and_sign entirely.
        // No TriageEngine, no mock HTTP: the public entry must refuse NeedsProof
        // before any proof work.
        let http = reqwest::Client::new();
        let signing_key = generate_dev_keypair();
        let candidate = needs_proof_secret_candidate("example.com", "/env-placeholder", "unused");
        let token = token_for(vec!["example.com"]);
        assert_eq!(candidate.confidence, Confidence::NeedsProof);

        let err = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect_err("direct prove_single_exchange must refuse NeedsProof");
        let msg = err.to_string();
        assert!(
            msg.contains("TriageEngine gate")
                && msg.contains("refusing direct prove_single_exchange"),
            "bypass must be refused by the independent NeedsProof guard, got: {msg}"
        );
        assert!(
            !msg.contains(TRIAGE_REJECTED_PREFIX) && !msg.contains(TRIAGE_UNREACHABLE_PREFIX),
            "this is the single-exchange guard, not the prove_and_sign triage branch, got: {msg}"
        );
    }

    #[tokio::test]
    async fn needs_proof_cannot_bypass_gate_via_walk_exposed_git() {
        let http = reqwest::Client::new();
        let token = token_for(vec!["example.com"]);
        let candidate = Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: "example.com".to_string(),
                vuln_class: VulnClass::ExposedGit,
                severity: Severity::Critical,
                discovered_at: Timestamp::now(),
                evidence: Evidence::default(),
            },
            confidence: Confidence::NeedsProof,
        };

        let err = match git_walk::walk_exposed_git(&token, &candidate, &http).await {
            Ok(_) => panic!("direct walk_exposed_git must refuse NeedsProof"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(
            msg.contains("TriageEngine gate") && msg.contains("refusing direct walk_exposed_git"),
            "bypass must be refused by the independent NeedsProof guard, got: {msg}"
        );
        assert!(
            !msg.contains(TRIAGE_REJECTED_PREFIX) && !msg.contains(TRIAGE_UNREACHABLE_PREFIX),
            "this is the git-walk guard, not the prove_and_sign triage branch, got: {msg}"
        );
    }

    #[tokio::test]
    async fn needs_proof_cannot_bypass_gate_via_prove_takeover() {
        let http = reqwest::Client::new();
        let token = token_for(vec!["example.com"]);
        let mut candidate = sample_takeover_candidate("example.com");
        candidate.confidence = Confidence::NeedsProof;

        let err = takeover_proof::prove_takeover(&token, &candidate, &http)
            .await
            .expect_err("direct prove_takeover must refuse NeedsProof");
        let msg = err.to_string();
        assert!(
            msg.contains("TriageEngine gate") && msg.contains("refusing direct prove_takeover"),
            "bypass must be refused by the independent NeedsProof guard, got: {msg}"
        );
        assert!(
            !msg.contains(TRIAGE_REJECTED_PREFIX) && !msg.contains(TRIAGE_UNREACHABLE_PREFIX),
            "this is the takeover guard, not the prove_and_sign triage branch, got: {msg}"
        );
    }

    #[tokio::test]
    async fn needs_proof_triage_rejected_refuses_to_sign_with_distinct_reason() {
        use colonia_common::triage_contract::FakeTriageEngine;

        let http = reqwest::Client::new();
        let signing_key = generate_dev_keypair();
        let candidate = needs_proof_secret_candidate("example.com", "/env-placeholder", "unused");
        let token = token_for(vec!["example.com"]);
        let engine = FakeTriageEngine::always_reject();

        let err = prove_and_sign(
            &token,
            &candidate,
            &http,
            &signing_key,
            None,
            Some(&engine),
            None,
        )
        .await
        .expect_err("confirmed=false must refuse to sign");
        let msg = err.to_string();
        assert!(
            msg.contains(TRIAGE_REJECTED_PREFIX),
            "reject reason must use {TRIAGE_REJECTED_PREFIX}, got: {msg}"
        );
        assert!(
            !msg.contains(TRIAGE_UNREACHABLE_PREFIX),
            "reject must not be conflated with unreachable, got: {msg}"
        );
    }

    #[tokio::test]
    async fn needs_proof_triage_error_refuses_to_sign_with_distinct_unreachable_reason() {
        use colonia_common::triage_contract::{FakeTriageEngine, TriageError};

        let http = reqwest::Client::new();
        let signing_key = generate_dev_keypair();
        let candidate = needs_proof_secret_candidate("example.com", "/env-placeholder", "unused");
        let token = token_for(vec!["example.com"]);
        let engine =
            FakeTriageEngine::failing(TriageError::Network("simulated transport failure".into()));

        let err = prove_and_sign(
            &token,
            &candidate,
            &http,
            &signing_key,
            None,
            Some(&engine),
            None,
        )
        .await
        .expect_err("triage Err must refuse to sign");
        let msg = err.to_string();
        assert!(
            msg.contains(TRIAGE_UNREACHABLE_PREFIX),
            "engine error must use {TRIAGE_UNREACHABLE_PREFIX}, got: {msg}"
        );
        assert!(
            !msg.contains(TRIAGE_REJECTED_PREFIX),
            "unreachable must not be conflated with rejected, got: {msg}"
        );
        assert!(
            msg.contains("simulated transport failure"),
            "underlying TriageError should remain visible, got: {msg}"
        );
    }

    // ---- Live fixture integration tests ------------------------------
    //
    // These run against the real fixture stack (fixtures/docker-compose.yml)
    // and are marked `#[ignore]` so they don't fail in an environment
    // without Docker running. To run them:
    //   docker compose -f fixtures/docker-compose.yml up -d
    //   COLONIA_PROVER_FIXTURE_TESTS=1 cargo test -p colonia-prover -- --ignored
    // (or `--include-ignored`; CI uses `--include-ignored` with the env var).
    // They target the fixture ports directly (localhost:8081 / :8082)
    // rather than the hostnames in fixtures/hosts.txt, so they don't
    // additionally depend on the system hosts file being edited.

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn git_walk_recovers_the_real_fixtures_exact_dummy_content() {
        let token = token_for(vec!["localhost:8081"]);
        let http = reqwest::Client::new();
        let candidate = Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: "localhost:8081".to_string(),
                vuln_class: VulnClass::ExposedGit,
                severity: Severity::Critical,
                discovered_at: Timestamp::now(),
                evidence: Evidence::default(),
            },
            confidence: Confidence::Confirmed,
        };

        let walk = git_walk::walk_exposed_git(&token, &candidate, &http)
            .await
            .expect("walking the real fixture's exposed .git must succeed");
        assert_eq!(walk.blob_name, "secret-config.txt");

        // Ground truth #1 (primary, environment-independent): re-read and
        // re-inflate the *same* git object straight from local disk,
        // bypassing HTTP entirely. This is the strict, unconditional
        // byte-for-byte check -- it would catch any real regression in
        // the walker itself.
        let local_object_path = format!(
            "../../fixtures/exposed-git/git-dir/objects/{}/{}",
            &walk.blob_sha[..2],
            &walk.blob_sha[2..]
        );
        let raw = std::fs::read(&local_object_path).unwrap_or_else(|err| {
            panic!("failed to read local git object at {local_object_path}: {err}")
        });
        let mut inflated = Vec::new();
        flate2::read::ZlibDecoder::new(&raw[..])
            .read_to_end(&mut inflated)
            .expect("local git object must be valid zlib");
        let nul_pos = inflated
            .iter()
            .position(|&b| b == 0)
            .expect("local git object must have a header");
        let expected_from_object_store = inflated[nul_pos + 1..].to_vec();
        assert_eq!(
            walk.blob_content, expected_from_object_store,
            "the walker's recovered blob content must byte-for-byte match the same object read directly from the local git object store"
        );

        // Ground truth #2 (the literal path named in this task): the
        // working-tree file at fixtures/exposed-git/secret-config.txt.
        // On a machine with `core.autocrlf=true` (confirmed: this one),
        // git rewrites LF -> CRLF on checkout into the working tree --
        // that's a local checkout setting, not something this repository
        // controls, and it does NOT affect the committed blob itself
        // (verified above) or what the fixture serves over HTTP (which
        // reads straight from `.git/objects`, never touched by
        // autocrlf). A strict byte-for-byte comparison against this path
        // would therefore be asserting something about the *tester's*
        // local git config, not about the walker or the fixture, so this
        // check normalizes CRLF -> LF before comparing -- the same
        // normalization git itself applies conceptually for an
        // autocrlf=true text file.
        let working_tree_bytes = std::fs::read("../../fixtures/exposed-git/secret-config.txt")
            .expect("fixture file must exist relative to the workspace root");
        let working_tree_normalized: Vec<u8> = {
            let mut out = Vec::with_capacity(working_tree_bytes.len());
            let mut iter = working_tree_bytes.iter().peekable();
            while let Some(&b) = iter.next() {
                if b == b'\r' && iter.peek() == Some(&&b'\n') {
                    continue;
                }
                out.push(b);
            }
            out
        };
        assert_eq!(
            walk.blob_content, working_tree_normalized,
            "the walker's recovered blob content must match fixtures/exposed-git/secret-config.txt \
             (after normalizing this machine's core.autocrlf=true CRLF checkout back to LF)"
        );

        let proof = walk.into_proof();
        let artifact = SignedArtifact::sign(
            Finding {
                id: Uuid::new_v4(),
                target: "localhost:8081".to_string(),
                vuln_class: VulnClass::ExposedGit,
                severity: Severity::Critical,
                discovered_at: Timestamp::now(),
                evidence: Evidence::default(),
            },
            &proof,
            &generate_dev_keypair(),
        );
        artifact
            .verify()
            .expect("artifact built from a real fixture walk must verify");
    }

    /// Permanent regression guard for the `fixtures/.gitattributes`
    /// path-prefix bug (see this PR): that bug silently let
    /// `core.autocrlf` corrupt `github-pages-404.html` from LF to CRLF for
    /// an unknown number of prompts, and neither `fixtures/verify.sh`'s
    /// `cmp` nor the byte-for-byte test above would have caught it, because
    /// both only compare the live body against the *same*
    /// possibly-corrupted on-disk file -- internally self-consistent, but
    /// blind to drift from the real world. This test instead anchors to
    /// the documented, externally-recorded provenance in
    /// `github-pages-404.SOURCE.txt` (captured via a real live fetch
    /// against the actual GitHub Pages 404 page), independent of whatever
    /// any given checkout currently has on disk.
    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn dangling_fixture_body_matches_its_documented_external_provenance() {
        let source_note =
            std::fs::read_to_string("../../fixtures/dangling-cname/github-pages-404.SOURCE.txt")
                .expect("provenance file must exist relative to the workspace root");
        let recorded_sha256 = source_note
            .lines()
            .find_map(|line| line.strip_prefix("# SHA256: "))
            .expect("provenance file must have a '# SHA256: <hex>' line")
            .trim()
            .to_ascii_lowercase();
        // Belt-and-suspenders: this literal was reviewed as part of this
        // PR. If the provenance file's own recorded hash ever silently
        // drifted (as opposed to a deliberate, reviewed re-capture), this
        // catches that too, rather than only trusting "whatever the file
        // currently says" as automatically correct.
        assert_eq!(
            recorded_sha256, "70d613e3acfba24fd2876fcbacaf639e1e111ef4d54baf70761c47673f37d6a3",
            "github-pages-404.SOURCE.txt's recorded SHA256 no longer matches what was reviewed in the PR that added \
             this test -- if the fixture body was legitimately re-captured update this literal deliberately, don't \
             just delete this assertion"
        );

        let http = reqwest::Client::new();
        let response = http
            .get("http://localhost:8082/")
            .send()
            .await
            .expect("GET against the real dangling-cname fixture must succeed");
        let body = response
            .bytes()
            .await
            .expect("must read the live response body")
            .to_vec();

        assert_eq!(
            body.len(),
            9115,
            "live dangling-cname body length no longer matches its documented provenance"
        );
        let actual_sha256 = hex::encode(sha2::Sha256::digest(&body));
        assert_eq!(
            actual_sha256, recorded_sha256,
            "the live dangling-cname-host body's SHA256 no longer matches its documented provenance in \
             github-pages-404.SOURCE.txt -- the fixture has drifted from the real GitHub Pages fingerprint \
             it's supposed to replicate"
        );
    }

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn takeover_proof_matches_the_real_fixtures_404_body_byte_for_byte() {
        let token = token_for(vec!["localhost:8082"]);
        let http = reqwest::Client::new();
        let candidate = sample_takeover_candidate("localhost:8082");

        let proof = takeover_proof::prove_takeover(&token, &candidate, &http)
            .await
            .expect("proving against the real dangling-cname fixture must succeed");

        let expected =
            std::fs::read_to_string("../../fixtures/dangling-cname/github-pages-404.html")
                .expect("fixture file must exist relative to the workspace root");
        let actual_body = proof
            .response
            .split_once("\n\n")
            .map(|(_, body)| body)
            .expect("proof response must have a header/body separator");
        assert_eq!(
            actual_body, expected,
            "the proof's captured response body must byte-for-byte match fixtures/dangling-cname/github-pages-404.html"
        );
    }
}
