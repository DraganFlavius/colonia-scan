//! Scope tokens are the *only* authorization primitive in Colonia. Every
//! network-touching action anywhere in the workspace MUST be checked against
//! a [`ScopeToken`] via [`assert_in_scope`] before it runs. There is no
//! "skip the check" escape hatch by design: helpers that touch the network
//! are expected to take `&ScopeToken` as a **mandatory, non-optional** first
//! argument, so omitting the scope check becomes a compile-time
//! missing-argument error, not a runtime oversight discovered in
//! production.
//!
//! Active exploitation (e.g. driving sqlmap against a confirmed SQLi) is a
//! **separate** permission from "scan my domain." Call
//! [`assert_active_exploitation_authorized`] in addition to
//! [`assert_in_scope`] before any such action — never fold the two guards.
//!
//! # Threat model
//! A [`ScopeToken`] is a signed authorization document: "the holder of
//! `issuer_pubkey`'s private key authorizes scanning `domains` between
//! `issued_at` and `expires_at`, and optionally authorizes active
//! exploitation." Anyone can construct the JSON *shape* of a
//! `ScopeToken` (it derives `Deserialize`), so **never treat one as
//! authoritative without verifying its signature** —
//! [`ScopeToken::verify_signature`] does that, and [`assert_in_scope`]
//! always calls it for you first.
//!
//! A valid signature only shows that the token is self-consistent: the
//! issuer key travels inside the token, so anyone can sign a token for any
//! domain with a key they just made. Whether the *issuer* may authorize
//! anything is a separate question, answered by [`crate::trust::TrustAnchors`]
//! and [`ScopeToken::verify_trusted`]. A token enters a process through
//! exactly two loaders (`colonia run` and `colonia-verify --replay`); both take
//! the anchors as a mandatory argument and refuse a token whose issuer is not
//! pinned, before anything else runs.

use crate::net_policy::{AddressPolicy, HostForm, host_form};
use crate::timestamp::Timestamp;
use crate::trust::{TrustAnchors, UntrustedIssuer, issuer_fingerprint};
use ed25519_dalek::{Signature, SignatureError, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A signed, time-boxed authorization to scan a fixed set of domains.
///
/// # Invariants
/// - `domains` is the exhaustive allow-list for this token; nothing outside
///   it (per the exact/wildcard matching rules documented on
///   [`assert_in_scope`]) may ever be targeted under it.
/// - `active_exploitation_authorized` is part of the **signed** payload
///   (same discipline as `domains` / `issued_at` / `expires_at`). It is
///   not a free-floating flag — flipping it after issuance invalidates the
///   signature. Default is `false` on construction and on deserialize when
///   the field is absent.
/// - `signature` is an Ed25519 signature by `issuer_pubkey` over the
///   canonical serialization of `(domains, issued_at, expires_at,
///   active_exploitation_authorized)` **only** — see
///   [`ScopeToken::signing_bytes`]. `issuer_pubkey` and `signature` are
///   deliberately excluded from the signed payload (a field cannot sign
///   over itself).
/// - A `ScopeToken` obtained from an untrusted source (deserialized JSON,
///   a network request, a file on disk, ...) must never be treated as
///   authoritative before [`ScopeToken::verify_signature`] — or
///   [`assert_in_scope`], which always calls it first — returns `Ok`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeToken {
    pub domains: Vec<String>,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    /// When `true`, the issuer explicitly authorized **active exploitation**
    /// (e.g. sqlmap against a confirmed SQLi), not merely passive scanning.
    /// Signed. Defaults to `false`.
    #[serde(default)]
    pub active_exploitation_authorized: bool,
    #[serde(with = "crate::serde_support")]
    pub issuer_pubkey: [u8; 32],
    #[serde(with = "crate::serde_support")]
    pub signature: [u8; 64],
    /// Which addresses the scanner may connect to under this token. **Not
    /// signed, not serialized, never read from a token file**: a token file
    /// must not be able to grant itself access to the operator's internal
    /// network, so every token that is built or deserialized starts at
    /// [`AddressPolicy::PublicOnly`] and only the operator's own code
    /// ([`ScopeToken::with_address_policy`], driven by the CLI flag
    /// `--allow-private-targets`) can relax it. See [`crate::net_policy`].
    #[serde(skip)]
    address_policy: AddressPolicy,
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
    /// The token verifies (or would), but its issuer is not one the operator
    /// pinned. Distinct from [`Self::InvalidSignature`]: nothing is wrong with
    /// the token's bytes, the problem is who signed it.
    #[error(transparent)]
    UntrustedIssuer(#[from] UntrustedIssuer),
    #[error("scope token expired at {expires_at} (checked at {now})")]
    Expired {
        expires_at: Timestamp,
        now: Timestamp,
    },
    #[error(
        "target host '{target_host}' is not covered by any domain authorized by this scope token"
    )]
    OutOfScope { target_host: String },
    #[error("target host '{target_host}' is refused by the address policy: {reason}")]
    AddressNotPermitted { target_host: String, reason: String },
    #[error(
        "scope token does not authorize active exploitation (active_exploitation_authorized=false); \
         re-issue with an explicit allow flag — scanning a domain is not the same permission as \
         actively exploiting a confirmed vulnerability"
    )]
    ActiveExploitationNotAuthorized,
}

impl ScopeToken {
    /// The exact bytes that are signed and verified: a canonical JSON
    /// encoding of `(domains, issued_at, expires_at,
    /// active_exploitation_authorized)`, in that field order, with no other
    /// fields present. Both [`ScopeToken::sign_new`] /
    /// [`ScopeToken::sign_new_with_active_exploitation`] and
    /// [`ScopeToken::verify_signature`] must use this same function, or
    /// verification will (correctly) fail.
    fn signing_bytes(
        domains: &[String],
        issued_at: Timestamp,
        expires_at: Timestamp,
        active_exploitation_authorized: bool,
    ) -> Vec<u8> {
        #[derive(Serialize)]
        struct SignedPayload<'a> {
            domains: &'a [String],
            issued_at: Timestamp,
            expires_at: Timestamp,
            active_exploitation_authorized: bool,
        }
        serde_json::to_vec(&SignedPayload {
            domains,
            issued_at,
            expires_at,
            active_exploitation_authorized,
        })
        .expect("serializing a ScopeToken signing payload is infallible")
    }

    /// Builds and signs a new token with
    /// [`active_exploitation_authorized`](Self::active_exploitation_authorized)
    /// set to **`false`**. Exists mainly for tests and local Milestone-1
    /// tooling; a real deployment's issuer is expected to run out-of-band
    /// from this codebase, not inside it.
    ///
    /// Call [`Self::sign_new_with_active_exploitation`] only when the issuer
    /// intentionally grants active-exploitation permission.
    pub fn sign_new(
        domains: Vec<String>,
        issued_at: Timestamp,
        expires_at: Timestamp,
        signing_key: &SigningKey,
    ) -> Self {
        Self::sign_new_with_active_exploitation(domains, issued_at, expires_at, false, signing_key)
    }

    /// Builds and signs a new token, setting
    /// [`active_exploitation_authorized`](Self::active_exploitation_authorized)
    /// explicitly. Prefer [`Self::sign_new`] unless active exploitation is
    /// intentionally granted.
    pub fn sign_new_with_active_exploitation(
        domains: Vec<String>,
        issued_at: Timestamp,
        expires_at: Timestamp,
        active_exploitation_authorized: bool,
        signing_key: &SigningKey,
    ) -> Self {
        let message = Self::signing_bytes(
            &domains,
            issued_at,
            expires_at,
            active_exploitation_authorized,
        );
        let signature = signing_key.sign(&message);
        Self {
            domains,
            issued_at,
            expires_at,
            active_exploitation_authorized,
            issuer_pubkey: signing_key.verifying_key().to_bytes(),
            signature: signature.to_bytes(),
            address_policy: AddressPolicy::default(),
        }
    }

    /// The same token under a different [`AddressPolicy`]. The policy is the
    /// operator's runtime choice and is not part of what the issuer signed.
    #[must_use]
    pub fn with_address_policy(mut self, policy: AddressPolicy) -> Self {
        self.address_policy = policy;
        self
    }

    /// The address policy every network call made under this token must obey.
    pub fn address_policy(&self) -> AddressPolicy {
        self.address_policy
    }

    /// Verifies that `signature` is a valid Ed25519 signature by
    /// `issuer_pubkey` over `(domains, issued_at, expires_at,
    /// active_exploitation_authorized)`.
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
        let message = Self::signing_bytes(
            &self.domains,
            self.issued_at,
            self.expires_at,
            self.active_exploitation_authorized,
        );
        verifying_key
            .verify_strict(&message, &signature)
            .map_err(ScopeError::InvalidSignature)
    }

    /// Checks that this token's issuer is one of `anchors`, and nothing else:
    /// it does not look at the signature, the domains or the expiry.
    ///
    /// Compares the raw `issuer_pubkey` bytes, so it is the same key that
    /// [`Self::verify_signature`] later uses to verify.
    pub fn check_issuer(&self, anchors: &TrustAnchors) -> Result<(), UntrustedIssuer> {
        if anchors.contains(&self.issuer_pubkey) {
            Ok(())
        } else {
            Err(UntrustedIssuer {
                issuer: issuer_fingerprint(&self.issuer_pubkey),
            })
        }
    }

    /// The full check for a token that came from outside the process: the
    /// issuer must be pinned ([`Self::check_issuer`]) and the signature must
    /// verify ([`Self::verify_signature`]).
    ///
    /// The issuer is checked **first**. A token signed by a stranger's key is
    /// reported as `UntrustedIssuer` even if its signature is also broken, and
    /// no signature work is done on a key nobody chose to trust. A token from
    /// a pinned issuer whose bytes were altered still fails as
    /// `InvalidSignature`. Expiry is not checked here; see
    /// [`assert_in_scope`], which checks it at the moment of use.
    pub fn verify_trusted(&self, anchors: &TrustAnchors) -> Result<(), ScopeError> {
        self.check_issuer(anchors)?;
        self.verify_signature()
    }

    /// True if `now` is at or after `expires_at`. The boundary instant
    /// itself counts as expired: a token is valid for `now < expires_at`,
    /// not `now <= expires_at`.
    pub fn is_expired(&self, now: Timestamp) -> bool {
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
/// `target_host` must be a plain hostname or IPv4 address, optionally with
/// `:port`. Anything else (URL syntax, whitespace, brackets, non-ASCII text,
/// an IPv6 literal) is refused as out of scope, even if it ends with an
/// authorized suffix.
///
/// This guard does **not** authorize active exploitation. Call
/// [`assert_active_exploitation_authorized`] separately before any such
/// action.
///
/// # Why `&ScopeToken`, not `Option<&ScopeToken>`
/// Every network-touching helper elsewhere in this workspace is expected to
/// require `&ScopeToken` as a mandatory first parameter, exactly like this
/// function does. That makes "I forgot to check scope" a compile error —
/// there is no token value to omit and still compile — instead of a logic
/// bug that only surfaces once something scans a target it shouldn't have.
pub fn assert_in_scope(token: &ScopeToken, target_host: &str) -> Result<(), ScopeError> {
    token.verify_signature()?;

    let now = Timestamp::now();
    if token.is_expired(now) {
        return Err(ScopeError::Expired {
            expires_at: token.expires_at,
            now,
        });
    }

    let normalized_target = normalize_host(target_host);
    // Fail closed on anything that is not a plain `host` or `host:port`. The
    // suffix rule below would otherwise accept `attacker.net/.example.com`
    // against `*.example.com`, and every caller interpolates the host it was
    // just cleared for straight into `http://{host}...`, so that string would
    // send the request to `attacker.net`.
    if !is_plain_authority(&normalized_target) {
        return Err(ScopeError::OutOfScope {
            target_host: normalized_target,
        });
    }
    let in_scope = token
        .domains
        .iter()
        .any(|domain| host_matches(domain, &normalized_target));
    if !in_scope {
        return Err(ScopeError::OutOfScope {
            target_host: normalized_target,
        });
    }
    // In scope by name. A host that is itself an address is never resolved,
    // so the address policy (which the DNS-level guard enforces for names)
    // has to be applied here, where every probe already passes through.
    assert_literal_address_permitted(token.address_policy(), &normalized_target)
}

/// Applies `policy` to a host that is written as an address. Names return
/// `Ok`: their addresses are checked when they are resolved.
fn assert_literal_address_permitted(
    policy: AddressPolicy,
    normalized_target: &str,
) -> Result<(), ScopeError> {
    let bare = match normalized_target.rsplit_once(':') {
        Some((name, _port)) => name,
        None => normalized_target,
    };
    match host_form(bare) {
        HostForm::Name => Ok(()),
        HostForm::Ipv4(ip) => policy.check(std::net::IpAddr::V4(ip)).map_err(|refused| {
            ScopeError::AddressNotPermitted {
                target_host: normalized_target.to_string(),
                reason: refused.to_string(),
            }
        }),
        HostForm::AmbiguousNumeric => Err(ScopeError::AddressNotPermitted {
            target_host: normalized_target.to_string(),
            reason: "not a hostname or a canonical dotted-decimal IPv4 address; URL parsers \
                     read forms like `2130706433` or `0x7f.1` as an address"
                .to_string(),
        }),
    }
}

/// Guard for **active exploitation** — a separate permission from
/// [`assert_in_scope`].
///
/// A real engagement's authorization for "scan my domain" and "actively
/// exploit confirmed SQL injection against my production database" are not
/// the same permission, even when granted by the same client. Both guards
/// must be called, independently, before any active exploitation action
/// (e.g. invoking sqlmap). Do not fold this check into [`assert_in_scope`].
///
/// Checks, in order:
/// 1. The token's signature is valid ([`ScopeToken::verify_signature`]) —
///    so a flipped `active_exploitation_authorized` bit cannot pass.
/// 2. [`ScopeToken::active_exploitation_authorized`] is `true`.
pub fn assert_active_exploitation_authorized(token: &ScopeToken) -> Result<(), ScopeError> {
    token.verify_signature()?;
    if !token.active_exploitation_authorized {
        return Err(ScopeError::ActiveExploitationNotAuthorized);
    }
    Ok(())
}

/// [`assert_in_scope`] for a target given as parsed URL parts, using the same
/// `host[:port]` convention every other scope check in this workspace uses:
/// the bare host when the URL carries no explicit port, `host:port` when it
/// does. A token that lists `example.com` therefore does **not** cover
/// `example.com:8443` (a different service), so a redirect to an unlisted port
/// fails closed.
///
/// Used by HTTP clients to decide whether a **redirect hop** may be followed:
/// [`assert_in_scope`] is called before the first request, but a server can
/// answer that request with a redirect to any host, and following it would
/// send a request that was never checked.
pub fn assert_url_authority_in_scope(
    token: &ScopeToken,
    host: &str,
    port: Option<u16>,
) -> Result<(), ScopeError> {
    match port {
        Some(port) => assert_in_scope(token, &format!("{host}:{port}")),
        None => assert_in_scope(token, host),
    }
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

/// True if `authority` is a plain hostname (or IPv4 address), optionally
/// followed by `:port`: ASCII letters, digits, `.`, `-` and `_` in the name
/// and 1 to 5 digits in the port, every dot-separated label non-empty. Nothing
/// else is a host: not URL syntax
/// (`/ ? # @ \\ %`), not whitespace or control characters, not brackets, not
/// non-ASCII text. IPv6 literals are refused too (fail closed); no scope entry
/// in this workspace names one.
fn is_plain_authority(authority: &str) -> bool {
    let (name, port) = match authority.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (authority, None),
    };
    if let Some(port) = port
        && (port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    // Every label non-empty: no leading dot, no `..`. (A trailing root dot was
    // already stripped by `normalize_host`.)
    name.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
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
    use crate::timestamp::Duration;

    fn token_for(domains: Vec<&str>) -> (SigningKey, ScopeToken) {
        let signing_key = generate_dev_keypair();
        let issued_at = Timestamp::now();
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
    fn sign_new_defaults_active_exploitation_to_false() {
        let (_key, token) = token_for(vec!["example.com"]);
        assert!(!token.active_exploitation_authorized);
        assert!(matches!(
            assert_active_exploitation_authorized(&token),
            Err(ScopeError::ActiveExploitationNotAuthorized)
        ));
    }

    #[test]
    fn active_exploitation_authorized_token_passes_separate_guard() {
        let signing_key = generate_dev_keypair();
        let issued_at = Timestamp::now();
        let expires_at = issued_at + Duration::hours(1);
        let token = ScopeToken::sign_new_with_active_exploitation(
            vec!["example.com".to_string()],
            issued_at,
            expires_at,
            true,
            &signing_key,
        );
        assert!(token.active_exploitation_authorized);
        assert!(assert_active_exploitation_authorized(&token).is_ok());
        // Domain scope is still independent — both must be called.
        assert!(assert_in_scope(&token, "example.com").is_ok());
    }

    #[test]
    fn tampering_active_exploitation_flag_after_signing_is_rejected() {
        // Prove the flag is in the signed bytes: flip ONLY
        // active_exploitation_authorized (domains / issued_at / expires_at /
        // signature / pubkey unchanged) and verify_signature must fail.
        let (_key, mut token) = token_for(vec!["example.com"]);
        assert!(!token.active_exploitation_authorized);
        assert!(token.verify_signature().is_ok());
        token.active_exploitation_authorized = true;
        let err = token.verify_signature().unwrap_err();
        assert!(matches!(err, ScopeError::InvalidSignature(_)));
    }

    #[test]
    fn missing_active_exploitation_field_deserializes_as_false() {
        let signing_key = generate_dev_keypair();
        let issued_at = Timestamp::now();
        let expires_at = issued_at + Duration::hours(1);
        let token = ScopeToken::sign_new(
            vec!["example.com".to_string()],
            issued_at,
            expires_at,
            &signing_key,
        );
        let mut value = serde_json::to_value(&token).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("active_exploitation_authorized");
        let round_trip: ScopeToken = serde_json::from_value(value).unwrap();
        assert!(!round_trip.active_exploitation_authorized);
        // Freshly signed tokens include the field as false in the signed
        // payload; stripping it from JSON and defaulting back to false
        // still verifies.
        assert!(round_trip.verify_signature().is_ok());
    }

    #[test]
    fn exact_domain_match_is_in_scope() {
        let (_key, token) = token_for(vec!["example.com"]);
        assert!(assert_in_scope(&token, "example.com").is_ok());
        assert!(assert_in_scope(&token, "EXAMPLE.COM").is_ok());
        assert!(assert_in_scope(&token, "example.com.").is_ok());
    }

    #[test]
    fn a_suffix_match_cannot_smuggle_url_syntax_past_a_wildcard() {
        let (_key, token) = token_for(vec!["*.example.com"]);
        for host in [
            "attacker.net/.example.com",
            "attacker.net?.example.com",
            "attacker.net#.example.com",
            "user@attacker.net/.example.com",
            "attacker.net\\.example.com",
            "attacker.net%2f.example.com",
            "%.example.com",
            ".example.com",
            "a..example.com",
            "a b.example.com",
            "a\tb.example.com",
            "a\nb.example.com",
            "[::1].example.com",
            "bücher.example.com",
        ] {
            assert!(
                matches!(
                    assert_in_scope(&token, host),
                    Err(ScopeError::OutOfScope { .. })
                ),
                "{host:?} must be out of scope"
            );
        }
    }

    #[test]
    fn plain_hosts_and_host_port_pairs_still_match() {
        // This test is about how host strings match the token's entries, and
        // its entries are loopback addresses, so it opts in to the relaxed
        // address policy. What the default policy does with them is pinned
        // by the `address_policy` tests below.
        let (_key, token) = token_for(vec!["*.example.com", "127.0.0.1:8081", "localhost"]);
        let token = token.with_address_policy(AddressPolicy::AllowPrivate);
        for host in [
            "a.example.com",
            "A.Example.COM.",
            "deep.er.example.com",
            "under_score.example.com",
            "127.0.0.1:8081",
            "localhost",
        ] {
            assert!(
                assert_in_scope(&token, host).is_ok(),
                "{host:?} must be in scope"
            );
        }
        // A port that the token does not list is still out of scope.
        assert!(assert_in_scope(&token, "127.0.0.1:8082").is_err());
        // Malformed ports are refused.
        for host in ["127.0.0.1:", "127.0.0.1:99999999", "127.0.0.1:80a", "a:b:c"] {
            assert!(assert_in_scope(&token, host).is_err(), "{host:?}");
        }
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
        let issued_at = Timestamp::now() - Duration::hours(2);
        let expires_at = Timestamp::now() - Duration::hours(1);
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

    // ---- Wire-format compatibility across the chrono -> time migration ----
    //
    // These two tokens were produced by the *pre-migration* implementation
    // (chrono `DateTime<Utc>`) with a fixed key (seed `[7; 32]`). Ed25519 is
    // deterministic, so both directions are checkable: the old signatures must
    // still verify, and signing the same inputs today must reproduce the old
    // JSON byte for byte. If either test fails, every previously issued
    // `ScopeToken` has just been invalidated.

    /// Fractional-second timestamps (9 and 3 digits), active exploitation on.
    const PRE_MIGRATION_TOKEN_FRACTIONAL: &str = r#"{"domains":["example.com","*.example.com"],"issued_at":"2023-11-14T22:13:20.123456789Z","expires_at":"2023-11-14T23:13:20.500Z","active_exploitation_authorized":true,"issuer_pubkey":[234,74,108,99,226,156,82,10,190,245,80,123,19,46,197,249,149,71,118,174,190,190,123,146,66,30,234,105,20,70,210,44],"signature":[102,23,229,36,66,57,51,191,137,120,70,180,141,65,214,87,112,66,129,79,7,161,41,114,67,88,25,10,107,40,124,192,80,95,38,90,128,28,159,224,149,233,204,175,182,16,43,44,5,217,236,197,94,193,177,241,20,230,87,116,210,3,119,5]}"#;
    /// Whole-second timestamps, active exploitation off.
    const PRE_MIGRATION_TOKEN_WHOLE: &str = r#"{"domains":["example.org"],"issued_at":"2023-11-14T22:13:20Z","expires_at":"2023-11-14T23:13:20Z","active_exploitation_authorized":false,"issuer_pubkey":[234,74,108,99,226,156,82,10,190,245,80,123,19,46,197,249,149,71,118,174,190,190,123,146,66,30,234,105,20,70,210,44],"signature":[12,142,99,254,195,85,39,76,145,226,236,243,29,89,177,82,87,166,125,54,158,83,138,76,117,26,191,214,114,139,145,144,126,203,2,167,35,76,35,239,55,19,162,55,83,62,221,112,212,50,3,61,2,241,53,90,192,134,108,45,202,177,141,3]}"#;

    fn fixed_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn at(secs: i64, nanos: i64) -> Timestamp {
        Timestamp::from_unix_timestamp(secs).unwrap() + Duration::nanoseconds(nanos)
    }

    #[test]
    fn tokens_signed_before_the_migration_still_verify() {
        for json in [PRE_MIGRATION_TOKEN_FRACTIONAL, PRE_MIGRATION_TOKEN_WHOLE] {
            let token: ScopeToken = serde_json::from_str(json).unwrap();
            token
                .verify_signature()
                .expect("a token signed by the chrono-based implementation must still verify");
        }
        let t: ScopeToken = serde_json::from_str(PRE_MIGRATION_TOKEN_FRACTIONAL).unwrap();
        assert_eq!(t.issued_at, at(1_700_000_000, 123_456_789));
        assert_eq!(t.expires_at, at(1_700_003_600, 500_000_000));
        assert!(t.active_exploitation_authorized);
    }

    #[test]
    fn signing_today_reproduces_pre_migration_tokens_exactly() {
        let fractional = ScopeToken::sign_new_with_active_exploitation(
            vec!["example.com".into(), "*.example.com".into()],
            at(1_700_000_000, 123_456_789),
            at(1_700_003_600, 500_000_000),
            true,
            &fixed_key(),
        );
        assert_eq!(
            serde_json::to_string(&fractional).unwrap(),
            PRE_MIGRATION_TOKEN_FRACTIONAL
        );
        let whole = ScopeToken::sign_new(
            vec!["example.org".into()],
            at(1_700_000_000, 0),
            at(1_700_003_600, 0),
            &fixed_key(),
        );
        assert_eq!(
            serde_json::to_string(&whole).unwrap(),
            PRE_MIGRATION_TOKEN_WHOLE
        );
    }

    #[test]
    fn pre_migration_token_is_still_tamper_evident() {
        // One nanosecond of drift in a signed timestamp must break it.
        let mut token: ScopeToken = serde_json::from_str(PRE_MIGRATION_TOKEN_FRACTIONAL).unwrap();
        token.expires_at = token.expires_at + Duration::nanoseconds(1);
        assert!(matches!(
            token.verify_signature(),
            Err(ScopeError::InvalidSignature(_))
        ));
        // And so must flipping the signed active-exploitation flag.
        let mut token: ScopeToken = serde_json::from_str(PRE_MIGRATION_TOKEN_WHOLE).unwrap();
        token.active_exploitation_authorized = true;
        assert!(matches!(
            token.verify_signature(),
            Err(ScopeError::InvalidSignature(_))
        ));
    }

    #[test]
    fn expiry_boundary_is_exclusive_after_migration() {
        let (_key, token) = token_for(vec!["example.com"]);
        assert!(!token.is_expired(token.expires_at - Duration::nanoseconds(1)));
        assert!(token.is_expired(token.expires_at));
        assert!(token.is_expired(token.expires_at + Duration::nanoseconds(1)));
    }

    #[test]
    fn url_authority_without_port_uses_the_bare_host() {
        let (_key, token) = token_for(vec!["example.com", "*.example.com"]);
        assert!(assert_url_authority_in_scope(&token, "example.com", None).is_ok());
        assert!(assert_url_authority_in_scope(&token, "www.example.com", None).is_ok());
        assert!(matches!(
            assert_url_authority_in_scope(&token, "evil.test", None),
            Err(ScopeError::OutOfScope { .. })
        ));
    }

    #[test]
    fn url_authority_with_port_must_be_listed_with_that_port() {
        let (_key, token) = token_for(vec!["example.com", "localhost:8081"]);
        // Listed with its port: covered.
        assert!(assert_url_authority_in_scope(&token, "localhost", Some(8081)).is_ok());
        // Same host, a port the token does not list: a different service.
        assert!(matches!(
            assert_url_authority_in_scope(&token, "localhost", Some(9999)),
            Err(ScopeError::OutOfScope { .. })
        ));
        // Listed bare host does not silently cover an explicit non-default port.
        assert!(matches!(
            assert_url_authority_in_scope(&token, "example.com", Some(8443)),
            Err(ScopeError::OutOfScope { .. })
        ));
    }

    fn anchors_of(keys: &[&SigningKey]) -> TrustAnchors {
        TrustAnchors::from_keys(keys.iter().map(|k| k.verifying_key().to_bytes())).unwrap()
    }

    #[test]
    fn a_token_from_a_pinned_issuer_is_trusted() {
        let (key, token) = token_for(vec!["example.com"]);
        assert!(token.check_issuer(&anchors_of(&[&key])).is_ok());
        assert!(token.verify_trusted(&anchors_of(&[&key])).is_ok());
    }

    #[test]
    fn a_token_from_a_stranger_is_refused_even_though_it_verifies() {
        // The attack this exists for: whoever can swap the token file signs a
        // fresh token for any domain with a key they just made.
        let (pinned, _) = token_for(vec!["example.com"]);
        let (attacker, forged) = token_for(vec!["victim.example"]);
        forged
            .verify_signature()
            .expect("the forgery is self-consistent");

        let anchors = anchors_of(&[&pinned]);
        let expected = issuer_fingerprint(&attacker.verifying_key().to_bytes());
        assert!(matches!(
            forged.verify_trusted(&anchors),
            Err(ScopeError::UntrustedIssuer(UntrustedIssuer { issuer })) if issuer == expected
        ));
        assert!(matches!(
            forged.check_issuer(&anchors),
            Err(UntrustedIssuer { .. })
        ));
    }

    #[test]
    fn the_issuer_is_judged_before_the_signature() {
        let (pinned, _) = token_for(vec!["example.com"]);
        let (_attacker, mut forged) = token_for(vec!["victim.example"]);
        forged.signature = [0u8; 64];
        // Signature also broken: the report is about *who*, not about bytes.
        assert!(matches!(
            forged.verify_trusted(&anchors_of(&[&pinned])),
            Err(ScopeError::UntrustedIssuer(_))
        ));
    }

    #[test]
    fn a_pinned_issuers_token_that_was_altered_fails_the_signature() {
        let (key, mut token) = token_for(vec!["example.com"]);
        token.domains.push("victim.example".to_string());
        let anchors = anchors_of(&[&key]);
        // The issuer is fine, so the anchor check passes on its own...
        assert!(token.check_issuer(&anchors).is_ok());
        // ...and the combined check still refuses it.
        assert!(matches!(
            token.verify_trusted(&anchors),
            Err(ScopeError::InvalidSignature(_))
        ));
    }

    #[test]
    fn claiming_a_pinned_key_does_not_borrow_its_trust() {
        // The attacker signs with their own key but writes the pinned
        // issuer's public key into the token. The anchor matches; the
        // signature cannot.
        let (pinned, _) = token_for(vec!["example.com"]);
        let (_attacker, mut forged) = token_for(vec!["victim.example"]);
        forged.issuer_pubkey = pinned.verifying_key().to_bytes();
        assert!(matches!(
            forged.verify_trusted(&anchors_of(&[&pinned])),
            Err(ScopeError::InvalidSignature(_))
        ));
    }

    #[test]
    fn any_of_several_pinned_issuers_is_accepted_for_rotation() {
        let (old, old_token) = token_for(vec!["example.com"]);
        let (new, new_token) = token_for(vec!["example.com"]);
        let anchors = anchors_of(&[&old, &new]);
        assert!(old_token.verify_trusted(&anchors).is_ok());
        assert!(new_token.verify_trusted(&anchors).is_ok());
        // Retiring the old key refuses the old token.
        assert!(matches!(
            old_token.verify_trusted(&anchors_of(&[&new])),
            Err(ScopeError::UntrustedIssuer(_))
        ));
    }

    #[test]
    fn url_authority_still_verifies_signature_and_expiry() {
        let (_key, mut token) = token_for(vec!["example.com"]);
        token.domains.push("evil.test".to_string());
        assert!(matches!(
            assert_url_authority_in_scope(&token, "evil.test", None),
            Err(ScopeError::InvalidSignature(_))
        ));
        let key = generate_dev_keypair();
        let expired = ScopeToken::sign_new(
            vec!["example.com".to_string()],
            Timestamp::now() - Duration::hours(2),
            Timestamp::now() - Duration::hours(1),
            &key,
        );
        assert!(matches!(
            assert_url_authority_in_scope(&expired, "example.com", None),
            Err(ScopeError::Expired { .. })
        ));
    }

    mod address_policy {
        use super::*;

        fn token_naming(entries: &[&str]) -> ScopeToken {
            token_for(entries.to_vec()).1
        }

        #[test]
        fn a_new_token_is_public_only() {
            let token = token_naming(&["example.com"]);
            assert_eq!(token.address_policy(), AddressPolicy::PublicOnly);
        }

        #[test]
        fn by_default_an_in_scope_address_literal_in_an_internal_range_is_refused() {
            let token = token_naming(&[
                "127.0.0.1",
                "127.0.0.1:8081",
                "10.0.0.5",
                "192.168.1.10",
                "172.16.0.1",
                "100.64.0.1",
                "169.254.169.254",
                "0.0.0.0",
            ]);
            for host in [
                "127.0.0.1",
                "127.0.0.1:8081",
                "10.0.0.5",
                "192.168.1.10",
                "172.16.0.1",
                "100.64.0.1",
                "169.254.169.254",
                "0.0.0.0",
            ] {
                assert!(
                    matches!(
                        assert_in_scope(&token, host),
                        Err(ScopeError::AddressNotPermitted { .. })
                    ),
                    "{host} is in scope by name but must be refused by address"
                );
            }
        }

        #[test]
        fn a_public_address_literal_and_any_name_pass_the_address_check() {
            let token = token_naming(&["8.8.8.8", "8.8.8.8:8443", "localhost", "*.example.com"]);
            for host in ["8.8.8.8", "8.8.8.8:8443", "localhost", "a.example.com"] {
                assert!(
                    assert_in_scope(&token, host).is_ok(),
                    "{host}: names are checked when they resolve, public literals pass"
                );
            }
        }

        #[test]
        fn allow_private_opens_internal_ranges_but_not_blocked_ones() {
            let token = token_naming(&[
                "127.0.0.1:8081",
                "10.0.0.5",
                "100.64.0.1",
                "169.254.169.254",
                "169.254.1.1",
                "100.100.100.200",
                "192.0.0.192",
                "168.63.129.16",
                "0.0.0.0",
                "224.0.0.1",
            ])
            .with_address_policy(AddressPolicy::AllowPrivate);
            for host in ["127.0.0.1:8081", "10.0.0.5", "100.64.0.1"] {
                assert!(assert_in_scope(&token, host).is_ok(), "{host}");
            }
            for host in [
                "169.254.169.254",
                "169.254.1.1",
                "100.100.100.200",
                "192.0.0.192",
                "168.63.129.16",
                "0.0.0.0",
                "224.0.0.1",
            ] {
                assert!(
                    matches!(
                        assert_in_scope(&token, host),
                        Err(ScopeError::AddressNotPermitted { .. })
                    ),
                    "{host} must stay blocked even with --allow-private-targets"
                );
            }
        }

        #[test]
        fn a_numeric_host_a_url_parser_would_read_as_an_address_is_refused() {
            // Matches by name, but `http://2130706433/` is 127.0.0.1 to a URL
            // parser, so it would skip every check meant for addresses.
            let token = token_naming(&["2130706433", "0x7f.1", "127.1", "010.0.0.1"])
                .with_address_policy(AddressPolicy::AllowPrivate);
            for host in ["2130706433", "0x7f.1", "127.1", "010.0.0.1"] {
                assert!(
                    matches!(
                        assert_in_scope(&token, host),
                        Err(ScopeError::AddressNotPermitted { .. })
                    ),
                    "{host}"
                );
            }
        }

        #[test]
        fn an_out_of_scope_address_is_out_of_scope_not_an_address_error() {
            let token = token_naming(&["example.com"]);
            assert!(matches!(
                assert_in_scope(&token, "127.0.0.1"),
                Err(ScopeError::OutOfScope { .. })
            ));
        }

        #[test]
        fn the_policy_is_not_signed_serialized_or_readable_from_a_token_file() {
            let token = token_naming(&["8.8.8.8"]).with_address_policy(AddressPolicy::AllowPrivate);
            // Relaxing the policy does not touch what the issuer signed.
            assert!(token.verify_signature().is_ok());

            let json = serde_json::to_string(&token).expect("serialize");
            assert!(!json.contains("address_policy"), "{json}");
            assert!(!json.contains("AllowPrivate"), "{json}");
            let back: ScopeToken = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back.address_policy(), AddressPolicy::PublicOnly);
            assert!(back.verify_signature().is_ok());

            // A token file that claims a policy cannot grant itself one.
            let mut value: serde_json::Value = serde_json::from_str(&json).expect("json");
            value["address_policy"] = serde_json::json!("AllowPrivate");
            let forged: ScopeToken = serde_json::from_value(value).expect("extra field ignored");
            assert_eq!(forged.address_policy(), AddressPolicy::PublicOnly);
        }

        #[test]
        fn the_policy_survives_a_clone() {
            let token =
                token_naming(&["example.com"]).with_address_policy(AddressPolicy::AllowPrivate);
            assert_eq!(token.clone().address_policy(), AddressPolicy::AllowPrivate);
        }
    }
}
