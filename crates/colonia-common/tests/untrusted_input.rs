//! Property tests for the code that reads untrusted input in `colonia-common`:
//! scope tokens, signed artifacts, raw-exchange proof framing and timestamps.
//!
//! These are not coverage-guided fuzzing (no corpus, no instrumentation): they
//! generate many random and structure-aware inputs per run and shrink failures
//! to a minimal case. Two kinds of property are checked:
//!
//! * **No panics.** Whatever the bytes, parsing returns `Ok` or `Err`. These
//!   parsers run on files and network data an attacker controls.
//! * **Security invariants.** Corrupting a signed object never widens what it
//!   authorizes, and a host outside a token's scope is never accepted.

use colonia_common::artifact::SignedArtifact;
use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::proof::{HttpReplayProof, Proof, RawExchangeProof};
use colonia_common::scope::{ScopeToken, assert_in_scope, generate_dev_keypair};
use colonia_common::timestamp::{Duration, Timestamp};
use proptest::collection::vec;
use proptest::prelude::*;
use uuid::Uuid;

fn token_for(domains: &[&str]) -> ScopeToken {
    let now = Timestamp::now();
    ScopeToken::sign_new(
        domains.iter().map(|d| (*d).to_string()).collect(),
        now,
        now + Duration::hours(1),
        &generate_dev_keypair(),
    )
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

fn sample_artifact() -> SignedArtifact {
    let proof = HttpReplayProof {
        request: "GET http://git-exposed.colonia.test/.git/HEAD HTTP/1.1".to_string(),
        response: "HTTP/1.1 200\n\nref: refs/heads/master".to_string(),
    };
    SignedArtifact::sign(sample_finding(), &proof, &generate_dev_keypair())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    // ---- ScopeToken -------------------------------------------------------

    /// Arbitrary bytes fed to the token deserializer never panic.
    #[test]
    fn scope_token_deserialize_never_panics_on_arbitrary_bytes(bytes in vec(any::<u8>(), 0..2048)) {
        let _ = serde_json::from_slice::<ScopeToken>(&bytes);
    }

    /// Token-shaped garbage: the right keys with hostile values. Anything that
    /// does deserialize must also survive verification without panicking.
    #[test]
    fn scope_token_shaped_garbage_never_panics(
        domains in r#"[ -~]{0,40}"#,
        issued in r#"[ -~]{0,40}"#,
        expires in r#"[ -~]{0,40}"#,
        tail in r#"[ -~]{0,80}"#,
    ) {
        let json = format!(
            r#"{{"domains":[{domains}],"issued_at":"{issued}","expires_at":"{expires}"{tail}}}"#
        );
        if let Ok(token) = serde_json::from_str::<ScopeToken>(&json) {
            let _ = assert_in_scope(&token, "example.com");
        }
    }

    /// Flip any one byte of a valid token. If the result still parses and still
    /// verifies, it must authorize exactly what the original did: a corrupted
    /// token may fail, but it must never succeed with different contents.
    #[test]
    fn a_corrupted_scope_token_never_verifies_with_different_contents(
        index in 0usize..4096,
        replacement in any::<u8>(),
    ) {
        let original = token_for(&["example.com", "*.example.org"]);
        let mut bytes = serde_json::to_vec(&original).unwrap();
        let i = index % bytes.len();
        bytes[i] = replacement;

        if let Ok(mutated) = serde_json::from_slice::<ScopeToken>(&bytes)
            && mutated.verify_signature().is_ok()
        {
            prop_assert_eq!(&mutated.domains, &original.domains);
            prop_assert_eq!(mutated.issued_at, original.issued_at);
            prop_assert_eq!(mutated.expires_at, original.expires_at);
            prop_assert_eq!(
                mutated.active_exploitation_authorized,
                original.active_exploitation_authorized
            );
        }
    }

    /// Whatever string is offered as a host, it never panics, and an exact
    /// entry accepts only that exact host (after the documented normalization).
    #[test]
    fn an_exact_scope_entry_accepts_only_that_host(host in any::<String>()) {
        let token = token_for(&["example.com"]);
        if assert_in_scope(&token, &host).is_ok() {
            prop_assert_eq!(host.trim_end_matches('.').to_ascii_lowercase(), "example.com");
        }
    }

    /// A wildcard entry accepts only real subdomains, and only things that are
    /// plausibly a hostname. In particular it must not accept a string that
    /// merely *ends with* `.example.com` while carrying URL syntax, because the
    /// scanners interpolate the accepted host straight into `http://{host}...`
    /// (`attacker.net/.example.com` would send the request to `attacker.net`).
    #[test]
    fn a_wildcard_scope_entry_accepts_only_plain_subdomains(
        host in any::<String>().prop_map(|s| format!("{s}.example.com")),
    ) {
        let token = token_for(&["*.example.com"]);
        if assert_in_scope(&token, &host).is_ok() {
            let normalized = host.trim_end_matches('.').to_ascii_lowercase();
            prop_assert!(normalized.ends_with(".example.com"), "accepted {host:?}");
            prop_assert!(normalized.len() > ".example.com".len(), "accepted the apex: {host:?}");
            prop_assert!(
                normalized
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')),
                "accepted a host carrying characters that are not part of a hostname: {host:?}"
            );
        }
    }

    /// Same property, aimed at the characters that matter: URL delimiters,
    /// credentials, whitespace and control characters attached to a suffix.
    #[test]
    fn url_syntax_attached_to_a_scope_suffix_is_never_in_scope(
        prefix in r#"[a-z0-9.-]{0,12}"#,
        delimiter in r#"[/?#@\\ \t\r\n%\[\]]"#,
        middle in r#"[a-z0-9.-]{0,12}"#,
    ) {
        let token = token_for(&["*.example.com"]);
        let host = format!("{prefix}{delimiter}{middle}.example.com");
        prop_assert!(
            assert_in_scope(&token, &host).is_err(),
            "{host:?} was accepted as in scope"
        );
    }

    // ---- SignedArtifact ---------------------------------------------------

    /// Arbitrary text never panics the artifact parser.
    #[test]
    fn signed_artifact_from_json_never_panics(text in any::<String>()) {
        let _ = SignedArtifact::from_json(&text);
    }

    /// Flip any one byte of the evidence: verification must fail.
    #[test]
    fn corrupting_artifact_evidence_always_fails_verification(
        index in 0usize..4096,
        replacement in any::<u8>(),
    ) {
        let mut artifact = sample_artifact();
        prop_assert!(artifact.verify().is_ok());
        let i = index % artifact.proof_evidence.len();
        prop_assume!(artifact.proof_evidence[i] != replacement);
        artifact.proof_evidence[i] = replacement;
        prop_assert!(artifact.verify().is_err());
    }

    /// Flip any one byte of the signed hash or the signature: verification fails.
    #[test]
    fn corrupting_artifact_hash_or_signature_always_fails_verification(
        in_signature in any::<bool>(),
        index in 0usize..64,
        flip in 1u8..=255,
    ) {
        let mut artifact = sample_artifact();
        if in_signature {
            artifact.signature[index % 64] ^= flip;
        } else {
            artifact.evidence_sha256[index % 32] ^= flip;
        }
        prop_assert!(artifact.verify().is_err());
    }

    /// An artifact survives its own JSON round trip and still verifies.
    #[test]
    fn artifact_json_round_trip_preserves_verification(
        request in any::<String>(),
        response in any::<String>(),
    ) {
        let proof = HttpReplayProof { request, response };
        let artifact = SignedArtifact::sign(sample_finding(), &proof, &generate_dev_keypair());
        let json = artifact.to_json().unwrap();
        let back = SignedArtifact::from_json(&json).unwrap();
        prop_assert!(back.verify().is_ok());
        prop_assert_eq!(back.proof_evidence, artifact.proof_evidence);
    }

    // ---- RawExchangeProof framing ----------------------------------------

    /// Arbitrary bytes never panic the length-prefixed decoder (including
    /// absurd declared lengths).
    #[test]
    fn raw_exchange_decode_never_panics(bytes in vec(any::<u8>(), 0..512)) {
        let _ = RawExchangeProof::from_evidence_bytes(&bytes);
    }

    /// Declared lengths that lie about the payload are rejected, not mis-split.
    #[test]
    fn raw_exchange_decode_rejects_lying_lengths(
        req_len in any::<u32>(),
        resp_len in any::<u32>(),
        body in vec(any::<u8>(), 0..64),
    ) {
        let mut bytes = req_len.to_le_bytes().to_vec();
        bytes.extend_from_slice(&body);
        bytes.extend_from_slice(&resp_len.to_le_bytes());
        if let Ok(decoded) = RawExchangeProof::from_evidence_bytes(&bytes) {
            // Accepted only when the lengths were truthful.
            prop_assert_eq!(decoded.request.len(), req_len as usize);
            prop_assert_eq!(decoded.response.len(), resp_len as usize);
        }
    }

    /// Encode then decode is the identity, whatever bytes (NULs included) the
    /// request and response contain.
    #[test]
    fn raw_exchange_round_trips(
        request in vec(any::<u8>(), 0..256),
        response in vec(any::<u8>(), 0..256),
    ) {
        let proof = RawExchangeProof { request, response };
        let decoded = RawExchangeProof::from_evidence_bytes(&proof.evidence_bytes()).unwrap();
        prop_assert_eq!(decoded, proof);
    }

    // ---- Timestamp --------------------------------------------------------

    /// Arbitrary text never panics the RFC 3339 parser.
    #[test]
    fn timestamp_parse_never_panics(text in any::<String>()) {
        let _ = Timestamp::parse_rfc3339(&text);
    }

    /// Anything that parses prints and parses back to the same instant, and the
    /// JSON form round-trips: the canonical text is what scope tokens sign.
    #[test]
    fn timestamp_text_round_trips(text in r#"[0-9TtZz:.+\- ]{0,40}"#) {
        if let Ok(parsed) = Timestamp::parse_rfc3339(&text) {
            let printed = parsed.to_rfc3339();
            prop_assert_eq!(Timestamp::parse_rfc3339(&printed).unwrap(), parsed);
            let json = serde_json::to_string(&parsed).unwrap();
            prop_assert_eq!(serde_json::from_str::<Timestamp>(&json).unwrap(), parsed);
        }
    }

    /// Every instant in range survives a unix-seconds and JSON round trip.
    #[test]
    fn timestamp_unix_round_trips(secs in -62_167_219_200i64..=253_402_300_799i64) {
        let t = Timestamp::from_unix_timestamp(secs).unwrap();
        prop_assert_eq!(t.unix_timestamp(), secs);
        let json = serde_json::to_string(&t).unwrap();
        prop_assert_eq!(serde_json::from_str::<Timestamp>(&json).unwrap(), t);
    }
}
