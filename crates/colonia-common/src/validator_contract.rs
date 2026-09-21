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

/// ZIP local-file header magic (`PK\x03\x04`). Use with
/// [`PathFingerprint::body_magic`] — never the printable substring `"PK"`
/// alone, which appears in ordinary prose.
pub const ZIP_LOCAL_FILE_HEADER_MAGIC: &[u8] = &[0x50, 0x4B, 0x03, 0x04];

/// Emptied by accident → compile failure, not a delayed test failure.
const _: () = assert!(!ZIP_LOCAL_FILE_HEADER_MAGIC.is_empty());

use crate::finding::{Severity, VulnClass};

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
/// `vuln_class` (and `severity`) are stated **on the entry itself** — there
/// is no runtime `service_name` → class map and no silent default remap.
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
/// Markers listed here must not duplicate `body_signature`.
///
/// `body_magic`, when `Some`, requires those exact bytes in the raw response
/// (e.g. [`ZIP_LOCAL_FILE_HEADER_MAGIC`]). Text markers alone must not be
/// used for binary formats whose printable prefix is a common coincidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathFingerprint {
    pub path: &'static str,
    pub service_name: &'static str,
    /// Flat [`VulnClass`] this exposure maps to — set at table construction.
    pub vuln_class: VulnClass,
    /// Severity for a confirmed hit of this fingerprint.
    pub severity: Severity,
    pub http_status: Option<u16>,
    pub body_signature: &'static str,
    /// Additional stable markers that must all be present. Empty when
    /// `body_signature` alone is sufficient. Must not repeat `body_signature`.
    pub extra_body_signatures: &'static [&'static str],
    /// Optional raw-byte magic that must appear in the response body.
    /// When set with empty text markers, magic alone confirms the body.
    pub body_magic: Option<&'static [u8]>,
}

impl PathFingerprint {
    /// True when `body` satisfies this fingerprint's text markers.
    /// Prefer [`Self::matches_bytes`] for responses that may be binary
    /// (ZIP, etc.); this delegates to it so magic-byte entries stay correct
    /// even when called with a UTF-8 string view.
    pub fn matches_body(&self, body: &str) -> bool {
        self.matches_bytes(body.as_bytes())
    }

    /// True when the raw response confirms this fingerprint.
    ///
    /// - If [`Self::body_magic`] is `Some`, those bytes must appear.
    /// - If text markers are configured (`body_signature` and/or extras),
    ///   the UTF-8 lossy view must contain every marker.
    /// - If only magic is configured (empty text markers), magic alone
    ///   confirms the body.
    /// - If neither magic nor text markers are configured, returns `false`
    ///   (never confirm on an empty signature).
    pub fn matches_bytes(&self, body: &[u8]) -> bool {
        let magic_ok = match self.body_magic {
            Some(magic) => contains_slice(body, magic),
            None => true,
        };
        if !magic_ok {
            return false;
        }

        let text_configured =
            !self.body_signature.is_empty() || !self.extra_body_signatures.is_empty();
        if !text_configured {
            // Magic-only entry (e.g. ZIP). Refuse empty fingerprints.
            return self.body_magic.is_some();
        }

        let text = String::from_utf8_lossy(body);
        text.contains(self.body_signature)
            && self
                .extra_body_signatures
                .iter()
                .all(|marker| text.contains(*marker))
    }
}

fn contains_slice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[cfg(test)]
mod path_fingerprint_tests {
    use super::*;

    #[test]
    fn zip_magic_rejects_printable_pk_prose() {
        let fp = PathFingerprint {
            path: "/backup.zip",
            service_name: "zip-backup",
            vuln_class: VulnClass::ExposedBackupFile,
            severity: Severity::High,
            http_status: Some(200),
            body_signature: "",
            extra_body_signatures: &[],
            body_magic: Some(ZIP_LOCAL_FILE_HEADER_MAGIC),
        };
        let prose = b"Download PK enterprise edition from the portal.";
        assert!(!fp.matches_bytes(prose));
        assert!(!fp.matches_body("Download PK enterprise edition from the portal."));
    }

    #[test]
    fn zip_magic_accepts_local_file_header() {
        let fp = PathFingerprint {
            path: "/backup.zip",
            service_name: "zip-backup",
            vuln_class: VulnClass::ExposedBackupFile,
            severity: Severity::High,
            http_status: Some(200),
            body_signature: "",
            extra_body_signatures: &[],
            body_magic: Some(ZIP_LOCAL_FILE_HEADER_MAGIC),
        };
        // Minimal local-file header prefix: magic + dummy remainder.
        let mut zip = vec![0x50, 0x4B, 0x03, 0x04];
        zip.extend_from_slice(b"dummy-zip-payload");
        assert!(fp.matches_bytes(&zip));
    }
}
