//! `colonia-verify`: an independent, minimal-dependency re-verifier for
//! `colonia_common::artifact::SignedArtifact` files produced by
//! `colonia-prover`.
//!
//! # Why this crate's production logic touches almost nothing from colonia-common
//! [`verify_artifact`] -- the default, no-network check -- reads exactly
//! one type from `colonia-common`: [`colonia_common::artifact::SignedArtifact`].
//! It never touches `colonia-common`'s scope, recon, or validator
//! machinery. That's deliberate: this tool is meant to be small enough
//! that a third party -- someone on a client's own security team, auditing
//! the signing scheme itself rather than trusting this project's own
//! say-so -- can read the whole thing and be convinced, without first
//! having to understand the rest of the Colonia pipeline.
//!
//! [`replay`] is the one exception, and a deliberate, reviewed one: `
//! --replay` makes *live* network requests, so it takes a
//! [`colonia_common::scope::ScopeToken`] and calls
//! [`colonia_common::scope::assert_in_scope`] on every URL before issuing
//! any of them -- the same non-negotiable rule every other network-facing
//! function in this workspace already follows (see
//! `colonia-common/CONTRACT.md`'s scope section). Before this was added,
//! `colonia-verify` was the one crate in the workspace that could issue a
//! live HTTP request with no scope check anywhere: anyone holding an
//! Ed25519 keypair could build their own self-consistent
//! `SignedArtifact` naming an arbitrary URL, sign it themselves, and run
//! `colonia-verify --replay --pubkey <their-own-key>` to make this tool
//! issue a live GET to that URL. `verify_artifact` itself still makes no
//! network request and needs no scope token -- only `--replay` does.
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

#![cfg_attr(test, allow(clippy::disallowed_methods))] // tests talk to local mock servers

use colonia_common::artifact::SignedArtifact;
use colonia_common::http_body::{self, MAX_TARGET_BODY_BYTES};
use colonia_common::scope::{ScopeToken, assert_in_scope, assert_url_authority_in_scope};
use colonia_common::trust::{TrustAnchors, UntrustedIssuer};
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
        "proof kind {0:?} is not supported for --replay (only \"http-replay\" can be live-replayed; \
         \"raw-exchange\" and other kinds are cryptographically verifiable via verify_artifact but \
         have no HTTP GET replay path)"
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
    #[error("recorded evidence contains a URL that could not be parsed as a URL: {0:?}")]
    MalformedUrl(String),
    #[error("refusing to replay {url:?}: out of scope for the given --scope-token ({reason})")]
    OutOfScope { url: String, reason: String },
    #[error("GET {url} failed: {reason}")]
    RequestFailed { url: String, reason: String },
}

/// Everything that can go wrong loading a `--scope-token` file for
/// [`replay`].
#[derive(Debug, Error)]
pub enum ScopeTokenLoadError {
    #[error("could not read --scope-token file ({path}): {reason}")]
    Unreadable { path: String, reason: String },
    #[error("--scope-token file ({path}) is not a valid ScopeToken JSON document: {reason}")]
    Malformed { path: String, reason: String },
    /// The token's issuer is not one the operator pinned with
    /// `--issuer-pubkey`. See [`colonia_common::trust`].
    #[error(
        "scope token was issued by {issuer}, which is not among the pinned issuer keys ({pinned}); \
         pass the public key of whoever issued this token with --issuer-pubkey only if you \
         trust them to authorize this replay",
        pinned = pinned.join(", ")
    )]
    UntrustedIssuer { issuer: String, pinned: Vec<String> },
}

/// Reads and parses `path` as a [`ScopeToken`] JSON document and requires
/// its issuer to be one of `anchors`.
///
/// The issuer is checked here because the key travels inside the token: a
/// signature by an unpinned key says nothing about authorization (see
/// [`colonia_common::trust`]). `anchors` is mandatory; there is no way to
/// load a token without naming who may have issued it.
///
/// This does **not** independently verify the token's signature or
/// expiry here -- exactly as everywhere else in this workspace, that
/// verification happens inside [`assert_in_scope`] (which [`replay`]
/// calls per-URL below), not as a separate up-front step. A syntactically
/// well-formed but invalid/expired/tampered token from a pinned issuer
/// still loads successfully here; it is rejected later, at the point it's
/// actually used to authorize a URL, with the same
/// [`colonia_common::scope::ScopeError`] reasons `assert_in_scope`
/// produces everywhere else in the codebase.
pub fn load_scope_token(
    path: &Path,
    anchors: &TrustAnchors,
) -> Result<ScopeToken, ScopeTokenLoadError> {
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
        .check_issuer(anchors)
        .map_err(
            |UntrustedIssuer { issuer }| ScopeTokenLoadError::UntrustedIssuer {
                issuer,
                pinned: anchors.fingerprints(),
            },
        )?;
    Ok(token)
}

/// Extracts the `host` (or `host:port`, matching the exact
/// `host[:port]` string convention `colonia_common::scope::assert_in_scope`
/// and every other network-facing function in this workspace already use
/// as their "target host" for scope checks) out of a full URL like
/// `http://localhost:8081/.git/HEAD`.
fn url_authority(url_str: &str) -> Result<String, ReplayError> {
    let parsed =
        reqwest::Url::parse(url_str).map_err(|_| ReplayError::MalformedUrl(url_str.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| ReplayError::MalformedUrl(url_str.to_string()))?;
    Ok(match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

/// Most redirect hops [`replay_client`] follows for one request (reqwest's
/// own default).
pub const MAX_REPLAY_REDIRECTS: usize = 10;

/// Builds the HTTP client `--replay` must use.
///
/// [`replay`] checks every URL taken from the evidence against the scope
/// token before issuing any of them, but a plain `reqwest::Client` then
/// follows redirects on its own, so a host in scope could answer
/// `302 Location: http://elsewhere/` and make `--replay` contact `elsewhere`,
/// a host the token never covered. This client holds every redirect hop to the
/// same token: a hop whose `host[:port]` is not covered is not followed, and
/// the 3xx response is returned as it is (reported as drift, since its body
/// will not match the recorded evidence).
pub fn replay_client(token: &ScopeToken) -> reqwest::Result<reqwest::Client> {
    let token_for_redirects = token.clone();
    colonia_common::guarded_net::guarded_client_builder(token.address_policy())
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            // `previous()` includes the initial URL, so `len() == n` means
            // `n - 1` hops were followed (same comparison as
            // `Policy::limited`).
            if attempt.previous().len() > MAX_REPLAY_REDIRECTS {
                return attempt.error("too many redirects");
            }
            let url = attempt.url();
            let covered = url.host_str().is_some_and(|host| {
                assert_url_authority_in_scope(&token_for_redirects, host, url.port()).is_ok()
            });
            if covered {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .build()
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
///
/// # Scope enforcement, and what it doesn't cover
/// Every URL extracted from the evidence is checked against `token` via
/// [`assert_in_scope`] **before any of them are issued** -- if even one
/// URL is out of scope, the entire replay is refused with
/// [`ReplayError::OutOfScope`] naming that URL; this never silently
/// replays the in-scope subset and drops the rest. This is a fail-closed,
/// all-or-nothing check, run once up front, not a per-request filter.
///
/// What this confirms: the live requests `--replay` is about to make stay
/// within a scope the *operator* explicitly supplied via `--scope-token`.
/// What this does **not** yet confirm: that the scope token's own issuer
/// is a trusted identity -- exactly like every other `ScopeToken` use in
/// this workspace today, `token` is accepted on nothing more than its own
/// internal self-consistency (a valid, unexpired signature over its own
/// contents), not against any external trust anchor or registry of
/// approved issuers. Pinning a real trust anchor for *who* is allowed to
/// issue scope tokens at all is a control-plane-era concern -- deliberately
/// out of scope for this local CLI tool today, same as it is everywhere
/// else `assert_in_scope` is called in this codebase.
pub async fn replay(
    artifact: &SignedArtifact,
    http: &reqwest::Client,
    token: &ScopeToken,
) -> Result<Vec<ReplayedRequest>, ReplayError> {
    if artifact.proof_kind != "http-replay" {
        // Explicit kind gate *before* any NUL-split / GET-line extraction.
        // A `"raw-exchange"` artifact must not fall through into
        // HttpReplayProof-shaped parsing (which could yield zero GETs and
        // a misleading empty success, or a confusing MalformedEvidence).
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

    // Fail closed: check every URL against `token` before issuing *any*
    // of them. One out-of-scope URL refuses the whole replay -- see the
    // "Scope enforcement" section on this function's own doc comment.
    for url in &urls {
        let authority = url_authority(url)?;
        assert_in_scope(token, &authority).map_err(|err| ReplayError::OutOfScope {
            url: url.clone(),
            reason: err.to_string(),
        })?;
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
        // The live body is attacker-controlled. One over the cap is a failed
        // replay, never a comparison against the part that was read.
        let body = http_body::read_bytes(response, MAX_TARGET_BODY_BYTES)
            .await
            .map_err(|e| ReplayError::RequestFailed {
                url: url.clone(),
                reason: e.to_string(),
            })?;
        // An empty body is a substring of every string, so `contains` would
        // report a "match" for any empty response (a redirect that was not
        // followed, a bare 404/204) no matter what was recorded. A body that
        // says nothing cannot confirm anything: fail closed and report drift.
        let body_matches_recorded_evidence = if body.is_empty() {
            false
        } else {
            match std::str::from_utf8(&body) {
                Ok(text) => response_text.contains(text),
                Err(_) => {
                    use base64::Engine as _;
                    let encoded = base64::engine::general_purpose::STANDARD.encode(&body);
                    response_text.contains(&encoded)
                }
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
    use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
    use colonia_common::proof::HttpReplayProof;
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::Timestamp;
    use ed25519_dalek::{Signer, SigningKey};
    use std::path::PathBuf;
    use uuid::Uuid;
    use wiremock::matchers::{method, path as wm_path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn unique_temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("colonia-verify-test-{label}-{}", Uuid::new_v4()))
    }

    fn anchors_for(key: &SigningKey) -> TrustAnchors {
        TrustAnchors::from_keys([key.verifying_key().to_bytes()]).unwrap()
    }

    fn write_token_file(dir: &std::path::Path, token: &ScopeToken) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join("scope.json");
        std::fs::write(&path, serde_json::to_string(token).unwrap()).unwrap();
        path
    }

    fn signed_by(key: &SigningKey, domains: &[&str]) -> ScopeToken {
        ScopeToken::sign_new(
            domains.iter().map(|d| d.to_string()).collect(),
            Timestamp::now(),
            Timestamp::now() + colonia_common::timestamp::Duration::hours(1),
            key,
        )
    }

    #[test]
    fn load_scope_token_accepts_a_token_from_a_pinned_issuer() {
        let key = generate_dev_keypair();
        let dir = unique_temp_dir("load-pinned");
        let path = write_token_file(&dir, &signed_by(&key, &["example.com"]));
        let loaded = load_scope_token(&path, &anchors_for(&key)).expect("pinned issuer must load");
        assert_eq!(loaded.domains, vec!["example.com".to_string()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_scope_token_refuses_a_token_from_an_unpinned_issuer() {
        let pinned = generate_dev_keypair();
        let stranger = generate_dev_keypair();
        let dir = unique_temp_dir("load-unpinned");
        let path = write_token_file(&dir, &signed_by(&stranger, &["example.com"]));

        let err = load_scope_token(&path, &anchors_for(&pinned)).unwrap_err();
        let stranger_fp =
            colonia_common::trust::issuer_fingerprint(&stranger.verifying_key().to_bytes());
        let pinned_fp =
            colonia_common::trust::issuer_fingerprint(&pinned.verifying_key().to_bytes());
        match &err {
            ScopeTokenLoadError::UntrustedIssuer { issuer, pinned } => {
                assert_eq!(issuer, &stranger_fp);
                assert_eq!(pinned, &vec![pinned_fp.clone()]);
            }
            other => panic!("expected UntrustedIssuer, got {other:?}"),
        }
        let message = err.to_string();
        assert!(message.contains(&stranger_fp) && message.contains(&pinned_fp));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The documented behaviour is kept: a tampered token from a *pinned*
    /// issuer still loads, and is refused per URL by `assert_in_scope`.
    #[test]
    fn a_tampered_token_from_a_pinned_issuer_still_fails_per_url_not_at_load() {
        let key = generate_dev_keypair();
        let mut token = signed_by(&key, &["example.com"]);
        token.domains.push("victim.example".to_string());
        let dir = unique_temp_dir("load-tampered");
        let path = write_token_file(&dir, &token);

        let loaded = load_scope_token(&path, &anchors_for(&key)).expect("loads");
        assert!(matches!(
            assert_in_scope(&loaded, "victim.example"),
            Err(colonia_common::scope::ScopeError::InvalidSignature(_))
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_scope_token_checks_the_file_before_the_issuer() {
        let anchors = anchors_for(&generate_dev_keypair());
        let dir = unique_temp_dir("load-missing");
        assert!(matches!(
            load_scope_token(&dir.join("nope.json"), &anchors),
            Err(ScopeTokenLoadError::Unreadable { .. })
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let junk = dir.join("junk.json");
        std::fs::write(&junk, "{}").unwrap();
        assert!(matches!(
            load_scope_token(&junk, &anchors),
            Err(ScopeTokenLoadError::Malformed { .. })
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    fn sample_finding() -> Finding {
        Finding {
            id: Uuid::new_v4(),
            target: "git-exposed.colonia.test".to_string(),
            vuln_class: VulnClass::ExposedGit,
            severity: Severity::Critical,
            discovered_at: Timestamp::now(),
            evidence: Evidence::default(),
        }
    }

    fn sample_proof() -> HttpReplayProof {
        HttpReplayProof {
            request: "GET http://git-exposed.colonia.test/.git/HEAD HTTP/1.1".to_string(),
            response: "HTTP/1.1 200\n\nref: refs/heads/master".to_string(),
        }
    }

    /// Same shape used by every other network-facing function's tests
    /// across this workspace (`colonia-recon`, `colonia-validator`,
    /// `colonia-prover`) -- a freshly self-signed, short-lived token
    /// authorizing exactly `domains`.
    // Opts in to the relaxed address policy: these tests talk to loopback mock
    // servers and fixtures. The default policy is tested in `colonia_common`.
    fn token_for(domains: Vec<&str>) -> ScopeToken {
        let signing_key = generate_dev_keypair();
        let issued_at = Timestamp::now();
        let expires_at = issued_at + colonia_common::timestamp::Duration::hours(1);
        ScopeToken::sign_new(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            &signing_key,
        )
        .with_address_policy(colonia_common::net_policy::AddressPolicy::AllowPrivate)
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

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = reqwest::Client::new();
        let results = replay(&artifact, &http, &token)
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

    /// `replay_client` is the one client `colonia-verify --replay` sends
    /// requests with. `localhost` is in scope by name and resolves to loopback:
    /// under the default policy no connection may be made, with the opt-in it
    /// is, so the policy is what decides and not the scope entry.
    #[tokio::test]
    async fn replay_client_refuses_a_name_that_resolves_to_loopback_unless_opted_in() {
        use colonia_common::net_policy::AddressPolicy;

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("reached"))
            .mount(&mock_server)
            .await;
        let host = format!("localhost:{}", mock_server.address().port());
        let url = format!("http://{host}/");

        let strict = token_for(vec![host.as_str()]).with_address_policy(AddressPolicy::PublicOnly);
        let err = replay_client(&strict)
            .expect("client")
            .get(&url)
            .send()
            .await
            .expect_err("loopback must be refused under the default policy");
        let mut chain = err.to_string();
        let mut source = std::error::Error::source(&err);
        while let Some(cause) = source {
            chain.push_str(&format!(" <- {cause}"));
            source = cause.source();
        }
        assert!(chain.contains("address policy"), "{chain}");
        assert!(
            mock_server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty(),
            "a refused address must not be connected to"
        );

        let relaxed = strict.with_address_policy(AddressPolicy::AllowPrivate);
        let body = replay_client(&relaxed)
            .expect("client")
            .get(&url)
            .send()
            .await
            .expect("the operator opted in")
            .text()
            .await
            .expect("body");
        assert_eq!(body, "reached");
    }

    /// Builds an `http-replay` artifact whose evidence records one GET of `url`
    /// and whose recorded response body is `recorded_body`.
    fn replay_artifact_for(url: &str, recorded_body: &str) -> SignedArtifact {
        let mut evidence = format!("[1] GET {url} HTTP/1.1").into_bytes();
        evidence.push(0);
        evidence.extend_from_slice(format!("[1] HTTP/1.1 200\n\n{recorded_body}").as_bytes());
        let mut artifact =
            SignedArtifact::sign(sample_finding(), &sample_proof(), &generate_dev_keypair());
        artifact.proof_evidence = evidence;
        artifact
    }

    #[tokio::test]
    async fn replay_does_not_follow_a_redirect_out_of_scope() {
        let out_of_scope = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("SECRET_KEY=abc"))
            .mount(&out_of_scope)
            .await;
        let in_scope = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/", out_of_scope.uri())),
            )
            .mount(&in_scope)
            .await;

        let artifact = replay_artifact_for(&format!("{}/start", in_scope.uri()), "SECRET_KEY=abc");
        let token = token_for(vec![in_scope.address().to_string().as_str()]);
        let http = replay_client(&token).unwrap();

        let results = replay(&artifact, &http, &token).await.unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(
            results[0].live_status, 302,
            "the redirect is reported, not followed"
        );
        assert!(
            !results[0].body_matches_recorded_evidence,
            "an unfollowed redirect must read as drift, never as a match"
        );
        assert!(
            out_of_scope.received_requests().await.unwrap().is_empty(),
            "--replay sent a request to a host outside the scope token"
        );
    }

    #[tokio::test]
    async fn replay_never_reports_an_empty_live_body_as_a_match() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let artifact =
            replay_artifact_for(&format!("{}/gone", server.uri()), "whatever was recorded");
        let host = server.address().to_string();
        let token = token_for(vec![host.as_str()]);

        let results = replay(&artifact, &reqwest::Client::new(), &token)
            .await
            .unwrap();

        assert_eq!(results[0].live_status, 204);
        assert!(
            !results[0].body_matches_recorded_evidence,
            "an empty body is a substring of everything and must not count as a match"
        );
    }

    #[tokio::test]
    async fn replay_follows_a_redirect_to_an_in_scope_host() {
        let destination = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("unchanged body"))
            .mount(&destination)
            .await;
        let in_scope = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/", destination.uri())),
            )
            .mount(&in_scope)
            .await;

        let artifact = replay_artifact_for(&format!("{}/start", in_scope.uri()), "unchanged body");
        let in_scope_host = in_scope.address().to_string();
        let destination_host = destination.address().to_string();
        let token = token_for(vec![in_scope_host.as_str(), destination_host.as_str()]);
        let http = replay_client(&token).unwrap();

        let results = replay(&artifact, &http, &token).await.unwrap();

        assert_eq!(results[0].live_status, 200);
        assert!(results[0].body_matches_recorded_evidence);
    }

    /// The live body during a replay is attacker-controlled. One over the cap
    /// is a failed replay, never a verdict: it must not be reported as a match
    /// (or as drift) on the strength of the part that was read.
    #[tokio::test]
    async fn replay_refuses_a_live_body_over_the_cap() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(vec![b'a'; MAX_TARGET_BODY_BYTES + 1]),
            )
            .mount(&server)
            .await;

        let artifact = replay_artifact_for(&format!("{}/start", server.uri()), "a");
        let host = server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = replay_client(&token).unwrap();

        match replay(&artifact, &http, &token).await {
            Err(ReplayError::RequestFailed { reason, .. }) => {
                assert!(reason.contains("-byte cap"), "wrong reason: {reason}");
            }
            Err(other) => panic!("expected RequestFailed about the cap, got {other}"),
            Ok(results) => panic!(
                "an oversized body must not produce a verdict, got {} result(s)",
                results.len()
            ),
        }
    }

    #[test]
    fn replay_rejects_an_unsupported_proof_kind() {
        let signing_key = generate_dev_keypair();
        let mut artifact = SignedArtifact::sign(sample_finding(), &sample_proof(), &signing_key);
        artifact.proof_kind = "some-future-proof-kind".to_string();

        // The unsupported-proof-kind check is the very first thing `replay`
        // does, before evidence is even parsed for URLs -- so which
        // domains this token authorizes is irrelevant here; it's never
        // consulted.
        let token = token_for(vec!["irrelevant.example.com"]);
        let http = reqwest::Client::new();
        let result = tokio_test_block_on(replay(&artifact, &http, &token));
        assert!(matches!(result, Err(ReplayError::UnsupportedProofKind(_))));
    }

    #[test]
    fn replay_rejects_raw_exchange_proof_kind_explicitly() {
        use colonia_common::proof::RawExchangeProof;
        let signing_key = generate_dev_keypair();
        let proof = RawExchangeProof::from_utf8_exchange(
            "DNS TXT example.com (reason=missing_spf)",
            "(no TXT records)",
        );
        let artifact = SignedArtifact::sign(sample_finding(), &proof, &signing_key);
        assert_eq!(artifact.proof_kind, "raw-exchange");

        let token = token_for(vec!["irrelevant.example.com"]);
        let http = reqwest::Client::new();
        let result = tokio_test_block_on(replay(&artifact, &http, &token));
        match result {
            Err(ReplayError::UnsupportedProofKind(kind)) => {
                assert_eq!(kind, "raw-exchange");
            }
            other => {
                panic!("raw-exchange must be refused with UnsupportedProofKind, got {other:?}")
            }
        }
    }

    /// SqlInjection evidence is framed as `raw-exchange` (sqlmap config /
    /// result JSON). `--replay` must refuse it specifically — live-replaying
    /// would mean re-injecting the same payload into the target later.
    #[test]
    fn replay_rejects_sql_injection_raw_exchange_artifact() {
        use colonia_common::proof::RawExchangeProof;
        let signing_key = generate_dev_keypair();
        let proof = RawExchangeProof::from_utf8_exchange(
            r#"{"target_url":"http://localhost:8088/product?id=1","parameter":"id","risk":1,"level":3}"#,
            r#"{"injectable":true,"dbms":"SQLite","technique":"boolean-based blind","raw_result_json":{}}"#,
        );
        let finding = Finding {
            id: Uuid::new_v4(),
            target: "localhost:8088".to_string(),
            vuln_class: VulnClass::SqlInjection,
            severity: Severity::High,
            discovered_at: Timestamp::now(),
            evidence: Evidence::default(),
        };
        let artifact = SignedArtifact::sign(finding, &proof, &signing_key);
        assert_eq!(artifact.proof_kind, "raw-exchange");
        assert_eq!(artifact.finding.vuln_class, VulnClass::SqlInjection);

        let token = token_for(vec!["localhost:8088"]);
        let http = reqwest::Client::new();
        let result = tokio_test_block_on(replay(&artifact, &http, &token));
        match result {
            Err(ReplayError::UnsupportedProofKind(kind)) => {
                assert_eq!(
                    kind, "raw-exchange",
                    "SqlInjection must never be live-replayable"
                );
            }
            other => panic!(
                "SqlInjection raw-exchange must be refused with UnsupportedProofKind, got {other:?}"
            ),
        }
    }

    /// The required regression test: a validly-self-signed `ScopeToken`
    /// authorizing one domain, an artifact whose evidence URL points at a
    /// *different*, out-of-scope host. `--replay` must refuse the entire
    /// replay with a clear scope-violation reason -- and, mock-enforced
    /// (not just log-checked, matching the `.expect(0)` pattern
    /// `colonia-validator`'s tests already use), zero HTTP requests may
    /// ever reach that host.
    #[tokio::test]
    async fn replay_refuses_an_out_of_scope_url_and_makes_zero_requests() {
        let mock_server = MockServer::start().await;
        // `.expect(0)`: wiremock panics on drop if this is ever matched.
        // If `replay` reached the network before (or despite) the scope
        // check below, this mock is well-formed enough to match and this
        // test would fail on drop independent of the assertions below.
        Mock::given(method("GET"))
            .and(wm_path("/.git/HEAD"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ref: refs/heads/master"))
            .expect(0)
            .mount(&mock_server)
            .await;

        let out_of_scope_host = mock_server.address().to_string();
        let request = format!("GET http://{out_of_scope_host}/.git/HEAD HTTP/1.1");
        let response = "HTTP/1.1 200\n\nref: refs/heads/master";
        let mut evidence = request.into_bytes();
        evidence.push(0);
        evidence.extend_from_slice(response.as_bytes());

        let signing_key = generate_dev_keypair();
        let mut artifact = SignedArtifact::sign(sample_finding(), &sample_proof(), &signing_key);
        artifact.proof_evidence = evidence;

        // Authorizes a completely different domain than the mock server's
        // actual address.
        let token = token_for(vec!["totally-different.example.com"]);
        let http = reqwest::Client::new();

        let result = replay(&artifact, &http, &token).await;
        match result {
            Err(ReplayError::OutOfScope { url, .. }) => {
                assert!(
                    url.contains(&out_of_scope_host),
                    "the OutOfScope error must name the actual out-of-scope URL, got {url:?}"
                );
            }
            other => {
                panic!("expected replay to refuse with ReplayError::OutOfScope, got {other:?}")
            }
        }

        let received = mock_server
            .received_requests()
            .await
            .expect("mock server must support request recording");
        assert!(
            received.is_empty(),
            "an out-of-scope URL must never be requested at all, got {} request(s)",
            received.len()
        );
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
    // ---- property tests: everything below reads attacker-controlled input ----
    //
    // Not coverage-guided fuzzing: many random and structure-aware inputs per
    // run, shrunk to a minimal case on failure. Each target must never panic,
    // and the security-relevant ones assert an invariant, not just survival.

    use proptest::prelude::*;

    /// A DNS label the `url` crate accepts as an ASCII host label: starts with
    /// a letter, then letters, digits and hyphens, and never begins with the
    /// reserved `xn--` ACE prefix. A label with that prefix is punycode, and
    /// the parser refuses it unless the rest decodes and re-encodes to the same
    /// string, so most random `xn--...` labels are rightly refused. Generating
    /// them here made a property about valid hosts fail about 7 times in 100
    /// runs; the refusal is pinned by its own test instead
    /// (`url_authority_refuses_an_invalid_punycode_label`).
    fn dns_label() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9-]{0,10}".prop_filter("reserved xn-- ACE prefix", |label| {
            !label.starts_with("xn--")
        })
    }

    /// One to four such labels joined with dots.
    fn dns_host() -> impl Strategy<Value = String> {
        proptest::collection::vec(dns_label(), 1..=4).prop_map(|labels| labels.join("."))
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// A label with the `xn--` ACE prefix that is not valid punycode is
    /// refused, never passed on as a host. Failing closed is the right
    /// behavior: the URL comes from recorded evidence, and a host the client
    /// cannot parse is not one the scope check can vouch for. These are the
    /// inputs that used to make the host property flaky.
    #[test]
    fn url_authority_refuses_an_invalid_punycode_label() {
        for url in [
            "http://a.xn--",
            "http://xn--",
            "http://uefw3.xn--f--:47839",
            "http://kefw3.xn--f--",
        ] {
            assert!(
                matches!(url_authority(url), Err(ReplayError::MalformedUrl(_))),
                "{url} must be refused, got {:?}",
                url_authority(url)
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Arbitrary text never panics the GET-line scan, and every URL it
        /// yields really sits in a `GET <url> HTTP/1.1` line of the input:
        /// nothing is invented and no other method is ever extracted.
        #[test]
        fn extract_get_urls_never_panics_and_only_returns_real_get_lines(text in any::<String>()) {
            for url in extract_get_urls(&text) {
                let needle = format!("GET {url} HTTP/1.1");
                prop_assert!(text.contains(&needle), "{url:?} is not from a GET line");
            }
        }

        /// Structure-aware: request-shaped lines with hostile URLs, mixed with
        /// other methods that must never be extracted.
        #[test]
        fn extract_get_urls_ignores_every_non_get_line(
            method in "(POST|PUT|DELETE|PATCH|HEAD|OPTIONS|get|Get)",
            url in "[ -~]{0,40}",
            prefix in r"(\[[0-9]{1,3}\] )?",
        ) {
            let line = format!("{prefix}{method} {url} HTTP/1.1");
            prop_assert!(extract_get_urls(&line).is_empty(), "extracted from {line:?}");
        }

        #[test]
        fn strip_bracketed_index_prefix_never_panics(line in any::<String>()) {
            let stripped = strip_bracketed_index_prefix(&line);
            prop_assert!(line.ends_with(stripped));
        }

        /// Arbitrary text never panics the URL authority extraction.
        #[test]
        fn url_authority_never_panics(text in any::<String>()) {
            let _ = url_authority(&text);
        }

        /// The authority is exactly `host[:port]` of the URL as the HTTP client
        /// itself parses it (same `url` crate), lower-cased, with default
        /// ports dropped: the string handed to the scope check is the host the
        /// request will really go to.
        #[test]
        fn url_authority_is_the_host_the_request_goes_to(
            host in dns_host(),
            port in proptest::option::of(1u16..=65535),
            path in r"(/[a-zA-Z0-9._~-]{0,10}){0,3}",
        ) {
            prop_assume!(port != Some(80));
            let url = match port {
                Some(port) => format!("http://{host}:{port}{path}"),
                None => format!("http://{host}{path}"),
            };
            let expected = match port {
                Some(port) => format!("{host}:{port}"),
                None => host.clone(),
            };
            prop_assert_eq!(url_authority(&url).unwrap(), expected);
        }

        /// Userinfo and backslash tricks must not change which host is scoped.
        /// With userinfo the host is what follows `@`; with a backslash (which
        /// a special-scheme URL treats as `/`) the host is what precedes it.
        /// Either way the scoped authority is where the request really goes,
        /// because this is the same `url` parser the HTTP client uses.
        #[test]
        fn url_authority_follows_userinfo_and_backslash_like_the_client(
            user in "[a-z]{1,8}",
            real in "[a-z]{1,8}\\.example",
        ) {
            prop_assert_eq!(
                url_authority(&format!("http://{user}@{real}/x")).unwrap(),
                real.clone()
            );
            prop_assert_eq!(
                url_authority(&format!("http://{user}.attacker\\@{real}/x")).unwrap(),
                format!("{user}.attacker")
            );
        }
    }

    proptest! {
        // File-system backed: fewer cases.
        #![proptest_config(ProptestConfig::with_cases(96))]

        /// Arbitrary bytes in a `--scope-token` file never panic the loader.
        #[test]
        fn load_scope_token_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
            let dir = unique_temp_dir("prop-token");
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("token.json");
            std::fs::write(&path, &bytes).unwrap();
            let anchors = TrustAnchors::from_keys([generate_dev_keypair().verifying_key().to_bytes()])
                .unwrap();
            let _ = load_scope_token(&path, &anchors);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// Arbitrary bytes in any of the three input files never panic the
        /// verifier, and never produce a verified artifact.
        #[test]
        fn verify_artifact_never_panics_and_never_passes_on_garbage(
            artifact in proptest::collection::vec(any::<u8>(), 0..1024),
            signature in proptest::collection::vec(any::<u8>(), 0..200),
            pubkey in proptest::collection::vec(any::<u8>(), 0..100),
        ) {
            let dir = unique_temp_dir("prop-verify");
            std::fs::create_dir_all(&dir).unwrap();
            let (a, s, k) = (dir.join("a.json"), dir.join("a.sig"), dir.join("k.pub"));
            std::fs::write(&a, &artifact).unwrap();
            std::fs::write(&s, &signature).unwrap();
            std::fs::write(&k, &pubkey).unwrap();
            let result = verify_artifact(&a, &s, &k);
            let _ = std::fs::remove_dir_all(&dir);
            prop_assert!(result.is_err());
        }

        /// `--replay` on arbitrary evidence, with a token that authorizes
        /// nothing the evidence can name, never panics and never succeeds:
        /// hostile evidence cannot make it issue a request or report a pass.
        #[test]
        fn replay_refuses_arbitrary_evidence_outside_the_token(
            request in r"(\[[0-9]{1,3}\] )?GET [ -~]{0,60} HTTP/1\.1(\n(\[[0-9]{1,3}\] )?GET [ -~]{0,60} HTTP/1\.1){0,3}",
            response in any::<String>(),
            raw in proptest::collection::vec(any::<u8>(), 0..256),
            structured in any::<bool>(),
        ) {
            let mut artifact =
                SignedArtifact::sign(sample_finding(), &sample_proof(), &generate_dev_keypair());
            artifact.proof_evidence = if structured {
                let mut e = request.into_bytes();
                e.push(0);
                e.extend_from_slice(response.as_bytes());
                e
            } else {
                raw
            };
            let token = token_for(vec!["authorized.invalid"]);
            let result = runtime().block_on(replay(&artifact, &reqwest::Client::new(), &token));
            prop_assert!(result.is_err());
        }
    }
}
