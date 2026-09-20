//! The contract between the validator (turns recon output into candidate
//! findings) and the prover (turns a [`Candidate`] into a signed
//! [`crate::artifact::SignedArtifact`]).

use crate::finding::Finding;

/// A candidate finding produced by the validator — not yet proven, and not
/// yet a [`crate::artifact::SignedArtifact`].
#[derive(Debug, Clone)]
pub struct Candidate {
    pub finding_draft: Finding,
    pub confidence: Confidence,
}

/// How sure the validator is that `finding_draft` is a real, exploitable
/// issue, as opposed to a heuristic hit that still needs live proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    /// The validator itself confirmed the issue (e.g. matched a known
    /// fingerprint precisely). The prover may still attach proof, but this
    /// candidate does not strictly require it to be trustworthy.
    Confirmed,
    /// The validator has a plausible hit, but it requires the prover to
    /// produce live evidence (e.g. an HTTP replay) before it can be
    /// reported.
    NeedsProof,
}

/// A known subdomain-takeover fingerprint: "if the CNAME points at
/// `cname_suffix` and the HTTP response matches `body_signature` (and, if
/// present, `http_status`), this is `service_name`'s
/// de-provisioned-resource page".
///
/// All fields are `'static` because these values are compiled-in constants
/// (the fingerprint database built on top of this type lives in
/// `colonia-validator`), not user-supplied data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TakeoverFingerprint {
    pub cname_suffix: &'static str,
    pub service_name: &'static str,
    pub http_status: Option<u16>,
    pub body_signature: &'static str,
}

/// A known-path fingerprint: "if `GET path` returns a body containing
/// `body_signature` (and every `extra_body_signatures` marker, and, if
/// present, matching `http_status`), this is `service_name` exposed on
/// that path".
///
/// # Scope: Mechanism 2 only
/// This type is deliberately scoped to **known-path exposure** (Milestone 2
/// Mechanism 2). It is **not** the fingerprint shape for response hygiene,
/// DNS hygiene, TLS, or unauthenticated network services — those mechanisms
/// use their own evidence and do not go through [`PathFingerprint`]. Do not
/// stretch this type to cover them; that would smuggle mechanism-specific
/// assumptions into a shared contract.
///
/// All fields are `'static` because these values are compiled-in constants
/// (the fingerprint database built on top of this type lives in
/// `colonia-validator`), not user-supplied data.
///
/// `body_signature` must be a **stable** product marker — a title tag, a
/// version-string *format*, a login-form field name. It must not be a
/// request-varying value such as a CSRF token. phpMyAdmin rotates `token`
/// and `set_session` on every GET; a signature built from the frozen
/// fixture zeros would miss every live instance.
///
/// `extra_body_signatures` is intentional: one marker alone is often too
/// weak (a page that merely mentions "phpMyAdmin" is not a login panel).
/// Requiring several stable markers together is stricter than a single
/// substring and is the preferred design for Mechanism 2 entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathFingerprint {
    pub path: &'static str,
    pub service_name: &'static str,
    pub http_status: Option<u16>,
    pub body_signature: &'static str,
    /// Additional stable markers that must all be present. Empty when
    /// `body_signature` alone is sufficient.
    pub extra_body_signatures: &'static [&'static str],
}

impl PathFingerprint {
    /// True when `body` contains [`Self::body_signature`] and every extra
    /// stable marker. This is a plain substring check, not a regex.
    pub fn matches_body(&self, body: &str) -> bool {
        body.contains(self.body_signature)
            && self
                .extra_body_signatures
                .iter()
                .all(|marker| body.contains(*marker))
    }
}
