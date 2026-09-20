//! Scope tokens are the *only* authorization primitive in Colonia. Every
//! network-touching action anywhere in the workspace MUST be checked against
//! a [`ScopeToken`] via [`assert_in_scope`] before it runs. There is no
//! "skip the check" escape hatch by design: helpers that touch the network
//! are expected to take `&ScopeToken` as a **mandatory, non-optional** first
//! argument, so omitting the scope check becomes a compile-time
//! missing-argument error, not a runtime oversight discovered in
//! production.
//!
//! # Threat model
//! A [`ScopeToken`] is a signed authorization document: "the holder of
//! `issuer_pubkey`'s private key authorizes scanning `domains` between
//! `issued_at` and `expires_at`". Anyone can construct the JSON *shape* of a
//! `ScopeToken` (it derives `Deserialize`), so **never treat one as
//! authoritative without verifying its signature** —
//! [`ScopeToken::verify_signature`] does that, and [`assert_in_scope`]
//! always calls it for you first.

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, SignatureError, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A signed, time-boxed authorization to scan a fixed set of domains.
///
/// # Invariants
/// - `domains` is the exhaustive allow-list for this token; nothing outside
///   it (per the exact/wildcard matching rules documented on
///   [`assert_in_scope`]) may ever be targeted under it.
/// - `signature` is an Ed25519 signature by `issuer_pubkey` over the
///   canonical serialization of `(domains, issued_at, expires_at)` **only**
///   — see [`ScopeToken::signing_bytes`]. `issuer_pubkey` and `signature`
///   are deliberately excluded from the signed payload (a field cannot sign
///   over itself).
/// - A `ScopeToken` obtained from an untrusted source (deserialized JSON,
///   a network request, a file on disk, ...) must never be treated as
///   authoritative before [`ScopeToken::verify_signature`] — or
///   [`assert_in_scope`], which always calls it first — returns `Ok`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeToken {
    pub domains: Vec<String>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(with = "crate::serde_support")]
    pub issuer_pubkey: [u8; 32],
    #[serde(with = "crate::serde_support")]
    pub signature: [u8; 64],
}

/// Everything that can go wrong verifying or applying a [`ScopeToken`].
///
/// Deliberately a closed, specific enum rather than `anyhow::Error`: code
/// about to make a network request needs to be able to match on *why* a
/// target was rejected (e.g. surface `Expired` differently from
/// `OutOfScope` to an operator), not just that it was rejected.
#[derive(Debug, Error)]
pub enum ScopeError {
    #[error("scope token signature is invalid: {0}")]
    InvalidSignature(#[source] SignatureError),
    #[error("scope token's issuer public key bytes are not a valid Ed25519 public key")]
    MalformedIssuerKey,
    #[error("scope token expired at {expires_at} (checked at {now})")]
    Expired {
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    },
    #[error(
        "target host '{target_host}' is not covered by any domain authorized by this scope token"
    )]
    OutOfScope { target_host: String },
}

impl ScopeToken {
    /// The exact bytes that are signed and verified: a canonical JSON
    /// encoding of `(domains, issued_at, expires_at)`, in that field order,
    /// with no other fields present. Both [`ScopeToken::sign_new`] and
    /// [`ScopeToken::verify_signature`] must use this same function, or
    /// verification will (correctly) fail.
    fn signing_bytes(
        domains: &[String],
        issued_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Vec<u8> {
        #[derive(Serialize)]
        struct SignedPayload<'a> {
            domains: &'a [String],
            issued_at: DateTime<Utc>,
            expires_at: DateTime<Utc>,
        }
        serde_json::to_vec(&SignedPayload {
            domains,
            issued_at,
            expires_at,
        })
        .expect("serializing a ScopeToken signing payload is infallible")
    }

    /// Builds and signs a new token. Exists mainly for tests and local
    /// Milestone-1 tooling; a real deployment's issuer is expected to run
    /// out-of-band from this codebase, not inside it.
    pub fn sign_new(
        domains: Vec<String>,
        issued_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
        signing_key: &SigningKey,
    ) -> Self {
        let message = Self::signing_bytes(&domains, issued_at, expires_at);
        let signature = signing_key.sign(&message);
        Self {
            domains,
            issued_at,
            expires_at,
            issuer_pubkey: signing_key.verifying_key().to_bytes(),
            signature: signature.to_bytes(),
        }
    }

    /// Verifies that `signature` is a valid Ed25519 signature by
    /// `issuer_pubkey` over `(domains, issued_at, expires_at)`.
    ///
    /// Uses **strict** verification ([`VerifyingKey::verify_strict`]), which
    /// additionally rejects weak public keys and malleable signatures —
    /// important for an authorization primitive, where signature
    /// malleability could otherwise let an attacker construct a second
    /// "valid" encoding of an already-issued token's signature.
    pub fn verify_signature(&self) -> Result<(), ScopeError> {
        let verifying_key = VerifyingKey::from_bytes(&self.issuer_pubkey)
            .map_err(|_| ScopeError::MalformedIssuerKey)?;
        let signature = Signature::from_bytes(&self.signature);
        let message = Self::signing_bytes(&self.domains, self.issued_at, self.expires_at);
        verifying_key
            .verify_strict(&message, &signature)
            .map_err(ScopeError::InvalidSignature)
    }

    /// True if `now` is at or after `expires_at`. The boundary instant
    /// itself counts as expired: a token is valid for `now < expires_at`,
    /// not `now <= expires_at`.
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

/// The **central scope guard** for the entire Colonia workspace. Every
/// network-touching action anywhere in this project must call this — or a
/// helper that itself calls this — before it runs, with no supported way to
/// opt out.
///
/// Checks, in order:
/// 1. The token's signature is valid ([`ScopeToken::verify_signature`]).
/// 2. The token has not expired, as of the moment this function runs
///    ([`ScopeToken::is_expired`]).
/// 3. `target_host` is covered by one of `token.domains`: either an exact,
///    case-insensitive match, or a strict subdomain of a `*.example.com`
///    wildcard entry. `*.example.com` authorizes `foo.example.com` and
///    `a.b.example.com`, but **not** `example.com` itself — list the apex
///    domain separately if you mean to authorize it too.
///
/// # Why `&ScopeToken`, not `Option<&ScopeToken>`
/// Every network-touching helper elsewhere in this workspace is expected to
/// require `&ScopeToken` as a mandatory first parameter, exactly like this
/// function does. That makes "I forgot to check scope" a compile error —
/// there is no token value to omit and still compile — instead of a logic
/// bug that only surfaces once something scans a target it shouldn't have.
pub fn assert_in_scope(token: &ScopeToken, target_host: &str) -> Result<(), ScopeError> {
    token.verify_signature()?;

    let now = Utc::now();
    if token.is_expired(now) {
        return Err(ScopeError::Expired {
            expires_at: token.expires_at,
            now,
        });
    }

    let normalized_target = normalize_host(target_host);
    let in_scope = token
        .domains
        .iter()
        .any(|domain| host_matches(domain, &normalized_target));
    if !in_scope {
        return Err(ScopeError::OutOfScope {
            target_host: normalized_target,
        });
    }
    Ok(())
}

/// Lowercases and strips a single trailing DNS root dot, so `"Example.com."`
/// and `"example.com"` are treated identically everywhere in this module.
fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Matches an already-normalized `target_host` against a single authorized
/// `domain` entry, which may be an exact host (`example.com`) or a
/// `*.`-prefixed wildcard (`*.example.com`).
fn host_matches(domain: &str, target_host: &str) -> bool {
    let domain = normalize_host(domain);
    match domain.strip_prefix("*.") {
        Some(suffix) => is_strict_subdomain(target_host, suffix),
        None => target_host == domain,
    }
}

/// True if `host` is a strict subdomain of `suffix` — i.e. `host` ends with
/// `.{suffix}` and is longer than `suffix` — so `evilexample.com` does NOT
/// count as a subdomain of `example.com` merely because it ends with the
/// same characters.
fn is_strict_subdomain(host: &str, suffix: &str) -> bool {
    host.len() > suffix.len()
        && host.ends_with(suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}

/// Test/dev-only helper: generates a fresh Ed25519 keypair.
///
/// Only intended for unit tests and Milestone-1 local development. A real
/// production issuer keypair must never be generated by, or ever live
/// inside, this codebase.
///
/// # Why `rand::rng()` and not `UnwrapErr(SysRng)`
/// `ed25519-dalek`'s own docs demonstrate seeding `SigningKey::generate`
/// with `rand_core::{OsRng, TryRngCore}::unwrap_err()` / the equivalent
/// `getrandom::{SysRng, rand_core::UnwrapErr}` pattern — drawing directly
/// from the OS's CSPRNG on every call, with no userspace PRNG in between.
/// This helper uses `rand::rng()` (`ThreadRng`) instead: a userspace CSPRNG
/// that is seeded from, and periodically reseeded by, OS entropy. Both are
/// cryptographically sound; `rand::rng()` was chosen here because it needed
/// one already-audited crate (`rand`) instead of wiring up `getrandom` and
/// `rand_core`'s newer fallible-RNG traits by hand, which is a reasonable
/// trade-off for a throwaway dev/test key but is **not** the more
/// conservative choice. A production signer — anything actually protecting
/// real authorization — should prefer the direct
/// `OsRng.unwrap_err()` / `UnwrapErr(SysRng)` path instead, so the identity
/// key's entropy never depends on a userspace PRNG implementation being
/// correct.
pub fn generate_dev_keypair() -> SigningKey {
    let mut rng = rand::rng();
    SigningKey::generate(&mut rng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn token_for(domains: Vec<&str>) -> (SigningKey, ScopeToken) {
        let signing_key = generate_dev_keypair();
        let issued_at = Utc::now();
        let expires_at = issued_at + Duration::hours(1);
        let token = ScopeToken::sign_new(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            &signing_key,
        );
        (signing_key, token)
    }

    #[test]
    fn exact_domain_match_is_in_scope() {
        let (_key, token) = token_for(vec!["example.com"]);
        assert!(assert_in_scope(&token, "example.com").is_ok());
        assert!(assert_in_scope(&token, "EXAMPLE.COM").is_ok());
        assert!(assert_in_scope(&token, "example.com.").is_ok());
    }

    #[test]
    fn wildcard_matches_subdomains_but_not_apex() {
        let (_key, token) = token_for(vec!["*.example.com"]);
        assert!(assert_in_scope(&token, "foo.example.com").is_ok());
        assert!(assert_in_scope(&token, "a.b.example.com").is_ok());
        assert!(assert_in_scope(&token, "example.com").is_err());
    }

    #[test]
    fn out_of_scope_target_is_rejected() {
        let (_key, token) = token_for(vec!["example.com"]);
        let err = assert_in_scope(&token, "not-example.com").unwrap_err();
        assert!(matches!(err, ScopeError::OutOfScope { .. }));

        // A lookalike suffix must not be treated as a subdomain match.
        let (_key2, wildcard_token) = token_for(vec!["*.example.com"]);
        let err = assert_in_scope(&wildcard_token, "evilexample.com").unwrap_err();
        assert!(matches!(err, ScopeError::OutOfScope { .. }));
    }

    #[test]
    fn expired_token_is_rejected() {
        let signing_key = generate_dev_keypair();
        let issued_at = Utc::now() - Duration::hours(2);
        let expires_at = Utc::now() - Duration::hours(1);
        let token = ScopeToken::sign_new(
            vec!["example.com".to_string()],
            issued_at,
            expires_at,
            &signing_key,
        );
        let err = assert_in_scope(&token, "example.com").unwrap_err();
        assert!(matches!(err, ScopeError::Expired { .. }));
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let (_key, mut token) = token_for(vec!["example.com"]);
        token.signature[0] ^= 0xFF;
        let err = assert_in_scope(&token, "example.com").unwrap_err();
        assert!(matches!(err, ScopeError::InvalidSignature(_)));
    }

    #[test]
    fn tampering_domains_after_signing_is_rejected() {
        // The signature covers `domains`, so mutating it post-signature
        // must be caught too — not just direct signature-byte tampering.
        let (_key, mut token) = token_for(vec!["example.com"]);
        token.domains.push("evil.com".to_string());
        let err = assert_in_scope(&token, "evil.com").unwrap_err();
        assert!(matches!(err, ScopeError::InvalidSignature(_)));
    }
}
