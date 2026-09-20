//! `colonia-verify`: an independent, minimal-dependency re-verifier for
//! `colonia_common::artifact::SignedArtifact` files produced by
//! `colonia-prover`.
//!
//! # Why this crate's production logic touches almost nothing from colonia-common
//! [`verify_artifact`] and [`replay`] -- the two functions that actually
//! do the verifying -- read exactly one type from `colonia-common`:
//! [`colonia_common::artifact::SignedArtifact`]. They never touch
//! `colonia-common`'s scope, recon, or validator machinery. That's
//! deliberate: this tool is meant to be small enough that a third party --
//! someone on a client's own security team, auditing the signing scheme
//! itself rather than trusting this project's own say-so -- can read the
//! whole thing and be convinced, without first having to understand the
//! rest of the Colonia pipeline. (This crate's *tests*, below, do also
//! reach into `colonia_common::finding` / `colonia_common::proof` /
//! `colonia_common::scope` to build sample fixtures to verify against --
//! that's test-only scaffolding, not part of what this crate ships or
//! relies on to do its actual job.)
//!
//! # Why `--pubkey` is a separate, externally-supplied file
//! `SignedArtifact` carries its own `signer_pubkey` field, and
//! `SignedArtifact::verify()` happily checks the internal signature
//! against it. But trusting a public key that travels *inside the same
//! file* you're verifying is close to meaningless as an authenticity
//! check: whoever can forge `proof_evidence`/`evidence_sha256`/`signature`
//! together can just as easily embed their own keypair's public half right
//! alongside it, and `SignedArtifact::verify()` would pass every time --
//! against a key nobody outside the forger ever agreed to trust. Real
//! third-party verification means comparing against a public key obtained
//! out-of-band, from the issuer you already trust -- that's what
//! `--pubkey issuer.pub` is for. This tool therefore treats the artifact's
//! *embedded* `signer_pubkey` as a claim to be checked against
//! `--pubkey`, in [`VerifyError::SignerMismatch`], never as a second,
//! independent source of truth on its own.
//!
//! # Both signatures are checked, not just one — see colonia-common/CONTRACT.md
//! `colonia-prover` writes two signatures per artifact: `SignedArtifact`'s
//! own internal `signature` field (over `evidence_sha256` only) and a
//! detached `.sig` file (over the *entire raw* `.json` file's bytes). They
//! cover disjoint things -- the internal one says nothing at all about
//! `finding`, `proof_kind`, or `signer_pubkey` -- so [`verify_artifact`]
//! checks both. This crate cannot depend on `colonia-prover` to call its
//! `read_and_verify_artifact_files` directly (verification must work
//! completely standalone, with no dependency on the proving side of the
//! pipeline), so this mirrors that function's logic instead, exactly as
//! `colonia-common/CONTRACT.md` instructs anything consuming a persisted
//! artifact to do.

use colonia_common::artifact::SignedArtifact;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::path::Path;
use thiserror::Error;

/// Every distinguishable way [`verify_artifact`] can fail. Deliberately
/// *not* collapsed into one generic "verification failed" error: a client
/// asking "why didn't this pass" deserves a real, specific answer --
/// malformed input, a hash that doesn't match, and an invalid signature
/// are three different problems with three different fixes.
#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("malformed artifact file ({path}): {reason}")]
    MalformedArtifactFile { path: String, reason: String },
    #[error("malformed signature file ({path}): {reason}")]
    MalformedSignatureFile { path: String, reason: String },
    #[error("malformed public key file ({path}): {reason}")]
    MalformedPubkeyFile { path: String, reason: String },
    #[error(
        "signer mismatch: the artifact's embedded signer_pubkey does not match the key in --pubkey -- \
         this artifact was not signed by the key you are trusting"
    )]
    SignerMismatch,
    #[error(
        "evidence hash mismatch: evidence_sha256 does not equal SHA-256(proof_evidence) -- \
         the evidence was tampered with or corrupted"
    )]
    EvidenceHashMismatch,
    #[error(
        "bad internal signature: SignedArtifact's `signature` field does not verify over \
         evidence_sha256 under the provided public key"
    )]
    InvalidInternalSignature,
    #[error(
        "bad detached signature: the .sig file does not verify over the raw artifact JSON \
         file's bytes under the provided public key -- `finding`, `proof_kind`, or \
         `signer_pubkey` may have been tampered with even though the evidence hash matched"
    )]
    InvalidDetachedSignature,
}

/// Independently re-verifies a persisted artifact against an
/// externally-supplied public key.
///
/// Checks, in this order, stopping at the first failure so the reported
/// reason is always the *first* real problem found, never a downstream
/// symptom of it:
/// 1. `artifact_path` reads and parses as a [`SignedArtifact`].
/// 2. `signature_path` reads and parses as 64 bytes of hex (a raw Ed25519
///    signature).
/// 3. `pubkey_path` reads and parses as 32 bytes of hex (a raw Ed25519
///    public key) that is itself a valid key.
/// 4. The artifact's embedded `signer_pubkey` equals the provided pubkey.
/// 5. `evidence_sha256` really is `SHA256(proof_evidence)`.
/// 6. The artifact's internal `signature` verifies over `evidence_sha256`.
/// 7. The detached signature verifies over the *entire raw artifact file's
///    bytes*.
///
/// Returns the parsed, fully-verified artifact only if every one of those
/// passes.
pub fn verify_artifact(
    artifact_path: &Path,
    signature_path: &Path,
    pubkey_path: &Path,
) -> Result<SignedArtifact, VerifyError> {
    let artifact_json_bytes =
        std::fs::read(artifact_path).map_err(|e| VerifyError::MalformedArtifactFile {
            path: artifact_path.display().to_string(),
            reason: format!("could not read file: {e}"),
        })?;
    let artifact_json_text = std::str::from_utf8(&artifact_json_bytes).map_err(|e| {
        VerifyError::MalformedArtifactFile {
            path: artifact_path.display().to_string(),
            reason: format!("not valid UTF-8: {e}"),
        }
    })?;
    let artifact = SignedArtifact::from_json(artifact_json_text).map_err(|e| {
        VerifyError::MalformedArtifactFile {
            path: artifact_path.display().to_string(),
            reason: format!("not a valid SignedArtifact JSON document: {e}"),
        }
    })?;

    let sig_hex = std::fs::read_to_string(signature_path).map_err(|e| {
        VerifyError::MalformedSignatureFile {
            path: signature_path.display().to_string(),
            reason: format!("could not read file: {e}"),
        }
    })?;
    let sig_bytes =
        hex::decode(sig_hex.trim()).map_err(|e| VerifyError::MalformedSignatureFile {
            path: signature_path.display().to_string(),
            reason: format!("not valid hex: {e}"),
        })?;
    let sig_len = sig_bytes.len();
    let sig_array: [u8; 64] =
        sig_bytes
            .try_into()
            .map_err(|_| VerifyError::MalformedSignatureFile {
                path: signature_path.display().to_string(),
                reason: format!("expected 64 bytes (a raw Ed25519 signature), got {sig_len}"),
            })?;
    let detached_signature = Signature::from_bytes(&sig_array);

    let pubkey_hex =
        std::fs::read_to_string(pubkey_path).map_err(|e| VerifyError::MalformedPubkeyFile {
            path: pubkey_path.display().to_string(),
            reason: format!("could not read file: {e}"),
        })?;
    let pubkey_bytes =
        hex::decode(pubkey_hex.trim()).map_err(|e| VerifyError::MalformedPubkeyFile {
            path: pubkey_path.display().to_string(),
            reason: format!("not valid hex: {e}"),
        })?;
    let pubkey_len = pubkey_bytes.len();
    let pubkey_array: [u8; 32] =
        pubkey_bytes
            .try_into()
            .map_err(|_| VerifyError::MalformedPubkeyFile {
                path: pubkey_path.display().to_string(),
                reason: format!("expected 32 bytes (a raw Ed25519 public key), got {pubkey_len}"),
            })?;
    let verifying_key =
        VerifyingKey::from_bytes(&pubkey_array).map_err(|e| VerifyError::MalformedPubkeyFile {
            path: pubkey_path.display().to_string(),
            reason: format!("not a valid Ed25519 public key: {e}"),
        })?;

    if artifact.signer_pubkey != pubkey_array {
        return Err(VerifyError::SignerMismatch);
    }

    let recomputed_hash: [u8; 32] = Sha256::digest(&artifact.proof_evidence).into();
    if recomputed_hash != artifact.evidence_sha256 {
        return Err(VerifyError::EvidenceHashMismatch);
    }

    let internal_signature = Signature::from_bytes(&artifact.signature);
    verifying_key
        .verify_strict(&artifact.evidence_sha256, &internal_signature)
        .map_err(|_| VerifyError::InvalidInternalSignature)?;

    verifying_key
        .verify_strict(&artifact_json_bytes, &detached_signature)
        .map_err(|_| VerifyError::InvalidDetachedSignature)?;

    Ok(artifact)
}

/// One request replayed by [`replay`], and what it found.
#[derive(Debug)]
pub struct ReplayedRequest {
    pub url: String,
    pub live_status: u16,
    /// Whether the live response body was found, byte-for-byte, somewhere
    /// in the recorded evidence's response text -- as raw text if the live
    /// body is valid UTF-8, or as its base64 encoding otherwise (matching
    /// how `colonia_common::proof::HttpReplayProof` embeds binary git
    /// object bodies). This is a substring check against the recorded
    /// evidence, not a full structural transcript diff: this crate doesn't
    /// depend on `HttpReplayProof` or colonia-prover's exact
    /// proof-rendering format (see this module's doc comment), so it
    /// can't parse that format's internal structure. A missing substring
    /// is still solid, real evidence the target has drifted since proving;
    /// a present one is still solid, real corroboration that it hasn't.
    pub body_matches_recorded_evidence: bool,
}

/// Everything that can go wrong in [`replay`].
#[derive(Debug, Error)]
pub enum ReplayError {
    #[error(
        "proof kind {0:?} is not supported for --replay (only \"http-replay\" is representable in this milestone)"
    )]
    UnsupportedProofKind(String),
    #[error(
        "proof_evidence has no NUL separator between request and response -- not a well-formed http-replay evidence blob"
    )]
    MalformedEvidence,
    #[error("proof_evidence's request/response halves are not valid UTF-8")]
    NotUtf8,
    #[error("no \"GET <url> HTTP/1.1\" request line found in the recorded evidence to replay")]
    NoRequestsFound,
    #[error("GET {url} failed: {reason}")]
    RequestFailed { url: String, reason: String },
}

/// Re-issues every `GET` request captured in `artifact`'s evidence, live,
/// and reports whether each live response body still appears in the
/// recorded evidence.
///
/// # Why only GET, structurally, not just by convention
/// [`extract_get_urls`] only ever extracts request lines of the literal
/// form `GET <url> HTTP/1.1` out of the recorded evidence text. There is
/// no code path anywhere in this function that can construct, or execute,
/// any other HTTP method -- a proof recorded with a non-GET request
/// (which nothing in this codebase ever produces) would simply not be
/// extracted at all, not "be replayed as GET anyway". That is what makes
/// "never anything that could re-trigger a takeover claim" a structural
/// property of this code, not a promise about it. This function performs
/// no writes, no claims, and nothing beyond exactly re-issuing requests
/// that were already, literally, issued once before to produce this same
/// artifact.
pub async fn replay(
    artifact: &SignedArtifact,
    http: &reqwest::Client,
) -> Result<Vec<ReplayedRequest>, ReplayError> {
    if artifact.proof_kind != "http-replay" {
        return Err(ReplayError::UnsupportedProofKind(
            artifact.proof_kind.clone(),
        ));
    }

    // Mirrors `colonia_common::proof::HttpReplayProof::evidence_bytes`'s
    // documented format exactly: `request bytes ++ 0x00 ++ response
    // bytes`. This crate doesn't depend on `HttpReplayProof` itself (see
    // this module's doc comment), so this replicates just that one
    // documented contract rather than importing the type.
    let nul_pos = artifact
        .proof_evidence
        .iter()
        .position(|&b| b == 0)
        .ok_or(ReplayError::MalformedEvidence)?;
    let request_text = std::str::from_utf8(&artifact.proof_evidence[..nul_pos])
        .map_err(|_| ReplayError::NotUtf8)?;
    let response_text = std::str::from_utf8(&artifact.proof_evidence[nul_pos + 1..])
        .map_err(|_| ReplayError::NotUtf8)?;

    let urls = extract_get_urls(request_text);
    if urls.is_empty() {
        return Err(ReplayError::NoRequestsFound);
    }

    let mut results = Vec::with_capacity(urls.len());
    for url in urls {
        let response = http
            .get(&url)
            .send()
            .await
            .map_err(|e| ReplayError::RequestFailed {
                url: url.clone(),
                reason: e.to_string(),
            })?;
        let live_status = response.status().as_u16();
        let body = response
            .bytes()
            .await
            .map_err(|e| ReplayError::RequestFailed {
                url: url.clone(),
                reason: e.to_string(),
            })?;
        let body_matches_recorded_evidence = match std::str::from_utf8(&body) {
            Ok(text) => response_text.contains(text),
            Err(_) => {
                use base64::Engine as _;
                let encoded = base64::engine::general_purpose::STANDARD.encode(&body);
                response_text.contains(&encoded)
            }
        };
        results.push(ReplayedRequest {
            url,
            live_status,
            body_matches_recorded_evidence,
        });
    }
    Ok(results)
}

/// Extracts every `<url>` out of literal `GET <url> HTTP/1.1` occurrences
/// in `text`, in order. Deliberately a plain string scan, not a regex or
/// an HTTP-parsing dependency: the two shapes this needs to handle in
/// practice -- `GET <url> HTTP/1.1` alone on a line, and `[N] GET <url>
/// HTTP/1.1` with a bracketed index prefix -- are both covered by
/// stripping an optional `[N] ` prefix and then requiring what remains to
/// *begin with* the literal verb `GET ` and *end with* the literal
/// `HTTP/1.1`.
///
/// # This is a structural verb check, not a substring search
/// This uses [`str::strip_prefix`] on `"GET "`, which only succeeds if the
/// (index-prefix-stripped) line **begins with** exactly those four bytes
/// -- not `line.find("GET ")`, which would also match `"GET "` occurring
/// *anywhere* in a line, including inside words like `"FORGET "` or
/// `"TARGET "` that are not the GET verb at all. An earlier version of
/// this function used `find` and had exactly that hole: a line like
/// `"FORGET http://evil/ HTTP/1.1"` would have been misread as a GET
/// request to `http://evil/`. With `strip_prefix`, a line not beginning
/// with the literal verb `GET ` can never be extracted, full stop -- there
/// is no byte pattern that reaches [`replay`]'s request loop without
/// having started with that exact four-byte prefix. See
/// `extract_get_urls_never_matches_a_get_like_substring_inside_another_word`
/// for the regression test this fix earned.
fn extract_get_urls(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let after_get = strip_bracketed_index_prefix(line).strip_prefix("GET ")?;
            after_get.strip_suffix(" HTTP/1.1").map(str::to_string)
        })
        .collect()
}

/// Strips a leading `"[<digits>] "` prefix if `line` has one (the shape
/// `colonia-prover`'s multi-exchange proof rendering uses, e.g. `"[1] "`),
/// otherwise returns `line` completely unchanged. Never strips anything
/// that isn't exactly `[`, one or more ASCII digits, `]`, then a space.
fn strip_bracketed_index_prefix(line: &str) -> &str {
    let Some(rest) = line.strip_prefix('[') else {
        return line;
    };
    let Some(close) = rest.find(']') else {
        return line;
    };
    let (digits, after_bracket) = rest.split_at(close);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return line;
    }
    // `after_bracket` still starts with `]`; skip it, then the one space.
    match after_bracket[1..].strip_prefix(' ') {
        Some(rest) => rest,
        None => line,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
    use colonia_common::proof::HttpReplayProof;
    use colonia_common::scope::generate_dev_keypair;
    use ed25519_dalek::{Signer, SigningKey};
    use std::path::PathBuf;
    use uuid::Uuid;
    use wiremock::matchers::{method, path as wm_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn unique_temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("colonia-verify-test-{label}-{}", Uuid::new_v4()))
    }

    fn sample_finding() -> Finding {
        Finding {
            id: Uuid::new_v4(),
            target: "git-exposed.colonia.test".to_string(),
            vuln_class: VulnClass::ExposedGit,
            severity: Severity::Critical,
            discovered_at: Utc::now(),
            evidence: Evidence::default(),
        }
    }

    fn sample_proof() -> HttpReplayProof {
        HttpReplayProof {
            request: "GET http://git-exposed.colonia.test/.git/HEAD HTTP/1.1".to_string(),
            response: "HTTP/1.1 200\n\nref: refs/heads/master".to_string(),
        }
    }

    /// Writes a locally-built [`SignedArtifact`] to disk as the three
    /// files `colonia-verify` expects: the artifact JSON, a *detached*
    /// signature over that JSON file's raw bytes (mirroring what
    /// `colonia-prover::write_artifact_files` produces -- this crate
    /// can't import that function directly, since it must not depend on
    /// `colonia-prover`), and an externally-supplied public key file.
    fn write_test_artifact_files(
        dir: &Path,
        artifact: &SignedArtifact,
        signing_key: &SigningKey,
    ) -> (PathBuf, PathBuf, PathBuf) {
        std::fs::create_dir_all(dir).unwrap();

        let json = artifact.to_json().unwrap();
        let json_path = dir.join("artifact.json");
        std::fs::write(&json_path, json.as_bytes()).unwrap();

        let detached_signature = signing_key.sign(json.as_bytes());
        let sig_path = dir.join("artifact.sig");
        std::fs::write(&sig_path, hex::encode(detached_signature.to_bytes())).unwrap();

        let pubkey_path = dir.join("issuer.pub");
        std::fs::write(
            &pubkey_path,
            hex::encode(signing_key.verifying_key().to_bytes()),
        )
        .unwrap();

        (json_path, sig_path, pubkey_path)
    }

    #[test]
    fn round_trip_verifies_and_passes() {
        let dir = unique_temp_dir("round-trip");
        let signing_key = generate_dev_keypair();
        let artifact = SignedArtifact::sign(sample_finding(), &sample_proof(), &signing_key);
        let (json_path, sig_path, pubkey_path) =
            write_test_artifact_files(&dir, &artifact, &signing_key);

        let verified = verify_artifact(&json_path, &sig_path, &pubkey_path)
            .expect("a freshly written, untampered artifact must verify");
        assert_eq!(verified.finding.id, artifact.finding.id);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn corrupted_signature_file_fails_with_bad_detached_signature_reason() {
        let dir = unique_temp_dir("corrupt-sig");
        let signing_key = generate_dev_keypair();
        let artifact = SignedArtifact::sign(sample_finding(), &sample_proof(), &signing_key);
        let (json_path, sig_path, pubkey_path) =
            write_test_artifact_files(&dir, &artifact, &signing_key);

        // Corrupt the *external* .sig file only: flip one byte of the
        // decoded signature, keep it a well-formed 64-byte hex blob, and
        // leave the artifact JSON and pubkey file completely untouched.
        // This is not a "malformed file" (still 128 valid hex chars) and
        // not a hash mismatch (proof_evidence is untouched) -- it must be
        // reported as exactly one thing: the detached signature no longer
        // verifies.
        let original_hex = std::fs::read_to_string(&sig_path).unwrap();
        let mut sig_bytes = hex::decode(original_hex.trim()).unwrap();
        sig_bytes[0] ^= 0xFF;
        std::fs::write(&sig_path, hex::encode(&sig_bytes)).unwrap();

        let err = verify_artifact(&json_path, &sig_path, &pubkey_path)
            .expect_err("a corrupted detached signature must not verify");
        assert!(
            matches!(err, VerifyError::InvalidDetachedSignature),
            "expected InvalidDetachedSignature, got: {err}"
        );
        assert!(
            err.to_string().contains("bad detached signature"),
            "reason string must clearly say 'bad detached signature', got: {err}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn corrupted_artifact_json_fails_with_hash_mismatch_reason() {
        let dir = unique_temp_dir("corrupt-json");
        let signing_key = generate_dev_keypair();
        let artifact = SignedArtifact::sign(sample_finding(), &sample_proof(), &signing_key);
        let (json_path, sig_path, pubkey_path) =
            write_test_artifact_files(&dir, &artifact, &signing_key);

        // Corrupt one byte of the artifact JSON's `proof_evidence` array
        // specifically (not an arbitrary byte anywhere in the file) --
        // that is the one field `evidence_sha256` is actually a hash of,
        // so this is what deterministically produces a hash-mismatch
        // failure rather than (also-true, but not what this test is
        // checking) a detached-signature failure from the file's bytes
        // simply having changed underneath it.
        let mut tampered =
            SignedArtifact::from_json(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
        tampered.proof_evidence[0] ^= 0xFF;
        std::fs::write(&json_path, tampered.to_json().unwrap()).unwrap();

        let err = verify_artifact(&json_path, &sig_path, &pubkey_path)
            .expect_err("a corrupted proof_evidence byte must fail the hash check");
        assert!(
            matches!(err, VerifyError::EvidenceHashMismatch),
            "expected EvidenceHashMismatch, got: {err}"
        );
        assert!(
            err.to_string().contains("evidence hash mismatch"),
            "reason string must clearly say 'evidence hash mismatch', got: {err}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn signer_pubkey_mismatch_is_a_distinct_reason() {
        let dir = unique_temp_dir("wrong-pubkey");
        let signing_key = generate_dev_keypair();
        let artifact = SignedArtifact::sign(sample_finding(), &sample_proof(), &signing_key);
        let (json_path, sig_path, _pubkey_path) =
            write_test_artifact_files(&dir, &artifact, &signing_key);

        // A completely different keypair's public half -- simulates
        // pointing colonia-verify at the wrong issuer.pub, or an artifact
        // that was never signed by the key you actually trust.
        let other_key = generate_dev_keypair();
        let wrong_pubkey_path = dir.join("wrong-issuer.pub");
        std::fs::write(
            &wrong_pubkey_path,
            hex::encode(other_key.verifying_key().to_bytes()),
        )
        .unwrap();

        let err = verify_artifact(&json_path, &sig_path, &wrong_pubkey_path)
            .expect_err("verifying against an unrelated public key must fail");
        assert!(
            matches!(err, VerifyError::SignerMismatch),
            "expected SignerMismatch, got: {err}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn malformed_files_are_reported_distinctly_not_generically() {
        let dir = unique_temp_dir("malformed");
        let signing_key = generate_dev_keypair();
        let artifact = SignedArtifact::sign(sample_finding(), &sample_proof(), &signing_key);
        let (json_path, sig_path, pubkey_path) =
            write_test_artifact_files(&dir, &artifact, &signing_key);

        let missing = dir.join("does-not-exist.json");
        assert!(matches!(
            verify_artifact(&missing, &sig_path, &pubkey_path),
            Err(VerifyError::MalformedArtifactFile { .. })
        ));

        let not_json = dir.join("not-json.json");
        std::fs::write(&not_json, b"not valid json at all").unwrap();
        assert!(matches!(
            verify_artifact(&not_json, &sig_path, &pubkey_path),
            Err(VerifyError::MalformedArtifactFile { .. })
        ));

        let bad_sig = dir.join("bad.sig");
        std::fs::write(&bad_sig, "not hex!!").unwrap();
        assert!(matches!(
            verify_artifact(&json_path, &bad_sig, &pubkey_path),
            Err(VerifyError::MalformedSignatureFile { .. })
        ));

        let short_pubkey = dir.join("short.pub");
        std::fs::write(&short_pubkey, "aabbcc").unwrap();
        assert!(matches!(
            verify_artifact(&json_path, &sig_path, &short_pubkey),
            Err(VerifyError::MalformedPubkeyFile { .. })
        ));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn extract_get_urls_handles_both_recorded_shapes_and_ignores_everything_else() {
        let text = "\
# a comment line, not a request
[1] GET http://host/.git/HEAD HTTP/1.1
[2] GET http://host/.git/objects/ab/cdef HTTP/1.1
POST http://host/should-never-be-extracted HTTP/1.1
GET http://plain-host/ HTTP/1.1";
        let urls = extract_get_urls(text);
        assert_eq!(
            urls,
            vec![
                "http://host/.git/HEAD",
                "http://host/.git/objects/ab/cdef",
                "http://plain-host/",
            ]
        );
    }

    /// Regression test for the exact hole an earlier `line.find("GET ")`
    /// implementation had: `"GET "` is a substring of plenty of things
    /// that are not the GET verb (`FORGET `, `TARGET `, `FORGETFUL `,
    /// ...). None of these must ever be mistaken for an extractable
    /// request line -- `--replay` must be structurally unable to issue a
    /// request derived from a line that didn't *begin* with the literal
    /// verb `GET `.
    #[test]
    fn extract_get_urls_never_matches_a_get_like_substring_inside_another_word() {
        let text = "\
FORGET http://evil.example/ HTTP/1.1
TARGET http://evil.example/ HTTP/1.1
FORGETFUL http://evil.example/ HTTP/1.1
[1] FORGET http://evil.example/ HTTP/1.1
xGET http://evil.example/ HTTP/1.1
GET http://the-only-real-one/ HTTP/1.1";
        let urls = extract_get_urls(text);
        assert_eq!(
            urls,
            vec!["http://the-only-real-one/"],
            "only the line that genuinely begins with the GET verb may ever be extracted"
        );
    }

    #[test]
    fn strip_bracketed_index_prefix_only_strips_a_genuine_numeric_index() {
        assert_eq!(
            strip_bracketed_index_prefix("[1] GET http://x/ HTTP/1.1"),
            "GET http://x/ HTTP/1.1"
        );
        assert_eq!(
            strip_bracketed_index_prefix("[42] GET http://x/ HTTP/1.1"),
            "GET http://x/ HTTP/1.1"
        );
        // Not a numeric index -- must be left completely alone, not
        // partially stripped.
        assert_eq!(
            strip_bracketed_index_prefix("[GET] http://x/ HTTP/1.1"),
            "[GET] http://x/ HTTP/1.1"
        );
        assert_eq!(
            strip_bracketed_index_prefix("GET http://x/ HTTP/1.1"),
            "GET http://x/ HTTP/1.1"
        );
        assert_eq!(
            strip_bracketed_index_prefix("[1]GET http://x/ HTTP/1.1"),
            "[1]GET http://x/ HTTP/1.1"
        );
    }

    /// Regression coverage for malformed or unexpected bracket shapes: none
    /// of these may ever cause `strip_bracketed_index_prefix` to consume
    /// more or less than a genuine `"[<digits>] "` prefix, and none may
    /// ever let a line reach `extract_get_urls`'s `strip_prefix("GET ")`
    /// check in a way that extracts something it shouldn't.
    #[test]
    fn strip_bracketed_index_prefix_is_safe_against_malformed_brackets() {
        // Unclosed bracket: no closing `]` at all -- must be left
        // completely alone, not have some other character mistaken for
        // the close.
        assert_eq!(
            strip_bracketed_index_prefix("[1 GET http://x/ HTTP/1.1"),
            "[1 GET http://x/ HTTP/1.1"
        );
        // Empty index (`[]`) -- digits is empty, must be rejected, not
        // treated as index "0" or stripped anyway.
        assert_eq!(
            strip_bracketed_index_prefix("[] GET http://x/ HTTP/1.1"),
            "[] GET http://x/ HTTP/1.1"
        );
        // Nested/doubled brackets -- `find(']')` locks onto the *first*
        // `]`, which lands the "digits" span on `"[1"` (not all-digit), so
        // this must be rejected outright, not partially unwrapped.
        assert_eq!(
            strip_bracketed_index_prefix("[[1]] GET http://x/ HTTP/1.1"),
            "[[1]] GET http://x/ HTTP/1.1"
        );
        // A `]` appearing later in the line, with no leading `[` at all --
        // must never be mistaken for closing a prefix that doesn't exist.
        assert_eq!(
            strip_bracketed_index_prefix("GET http://x/1] HTTP/1.1"),
            "GET http://x/1] HTTP/1.1"
        );
        // A bracket pair with nothing after it at all.
        assert_eq!(strip_bracketed_index_prefix("[1]"), "[1]");
    }

    /// End-to-end version of the above: fed through the full
    /// `extract_get_urls` pipeline, none of these malformed-prefix lines
    /// may ever be extracted as a URL, and the one genuinely well-formed
    /// line among them must still be extracted correctly.
    #[test]
    fn extract_get_urls_rejects_malformed_bracket_prefixed_lines() {
        let text = "\
[1 GET http://unclosed-bracket.example/ HTTP/1.1
[] GET http://empty-index.example/ HTTP/1.1
[[1]] GET http://nested-brackets.example/ HTTP/1.1
[1] GET http://the-only-real-one/ HTTP/1.1";
        assert_eq!(
            extract_get_urls(text),
            vec!["http://the-only-real-one/"],
            "malformed bracket prefixes must never let a line through to extraction"
        );
    }

    #[tokio::test]
    async fn replay_detects_a_match_and_a_drift() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wm_path("/still-there"))
            .respond_with(ResponseTemplate::new(200).set_body_string("unchanged body"))
            .mount(&mock_server)
            .await;
        Mock::given(method("GET"))
            .and(wm_path("/moved-on"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("a completely different body now"),
            )
            .mount(&mock_server)
            .await;

        let base = mock_server.uri();
        let request =
            format!("[1] GET {base}/still-there HTTP/1.1\n\n[2] GET {base}/moved-on HTTP/1.1");
        let response = "[1] HTTP/1.1 200\n\nunchanged body\n\n[2] HTTP/1.1 200\n\nsomething that used to be here";
        let mut evidence = request.into_bytes();
        evidence.push(0);
        evidence.extend_from_slice(response.as_bytes());

        let signing_key = generate_dev_keypair();
        let mut artifact = SignedArtifact::sign(sample_finding(), &sample_proof(), &signing_key);
        artifact.proof_evidence = evidence;

        let http = reqwest::Client::new();
        let results = replay(&artifact, &http)
            .await
            .expect("replay must succeed against a live mock server");
        assert_eq!(results.len(), 2);
        assert!(
            results[0].body_matches_recorded_evidence,
            "unchanged body must still be found in recorded evidence"
        );
        assert!(
            !results[1].body_matches_recorded_evidence,
            "a body that has since changed must be reported as drift"
        );
    }

    #[test]
    fn replay_rejects_an_unsupported_proof_kind() {
        let signing_key = generate_dev_keypair();
        let mut artifact = SignedArtifact::sign(sample_finding(), &sample_proof(), &signing_key);
        artifact.proof_kind = "some-future-proof-kind".to_string();

        let http = reqwest::Client::new();
        let result = tokio_test_block_on(replay(&artifact, &http));
        assert!(matches!(result, Err(ReplayError::UnsupportedProofKind(_))));
    }

    /// Tiny helper so the one synchronous test above doesn't need to be
    /// promoted to `#[tokio::test]` just to call an `async fn` that, in
    /// this specific case, returns before ever awaiting anything.
    fn tokio_test_block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(fut)
    }
}
