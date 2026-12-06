//! Trust anchors for scope-token issuers (threat-model item O-04).
//!
//! A [`crate::scope::ScopeToken`] carries its own `issuer_pubkey`, so its
//! signature only proves that *someone* holding *some* key signed it. Anyone
//! can generate a key, sign a token for any domain, and the token verifies.
//! A signature check without a trust anchor therefore establishes
//! self-consistency, not authorization.
//!
//! [`TrustAnchors`] is the set of issuer public keys the operator has chosen
//! to trust, supplied out of band (`--issuer-pubkey <file>`, repeatable so a
//! key can be rotated without a flag day). A token whose `issuer_pubkey` is
//! not in the set is refused, whatever its signature says.
//!
//! # What this does and does not protect
//! It stops a token that arrived through a channel the operator does not
//! fully control (a CI artifact, a shared drive, a ticket attachment) from
//! being replaced by one an attacker signed with their own key. It also stops
//! the wrong engagement's token, or a developer's self-signed one, from being
//! used in a real run.
//!
//! It does **not** stop an operator who controls the command line and means
//! to scan something they have no right to: that person can pin their own
//! key. A control plane that distributes anchors to machines the operator
//! cannot edit is the answer to that, and is out of scope here.
//!
//! # No ambient fallback
//! Anchors come only from explicit arguments. There is no environment
//! variable, home-directory file or compiled-in key to fall back on: any of
//! those would be state a process in the pipeline could change without the
//! operator naming it on the command line.

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use thiserror::Error;

/// A public-key file is one line of hex: 64 characters and a newline. Anything
/// near this size is already wrong; the cap keeps a path that points at a
/// device or an enormous file from being read to the end.
pub const MAX_PUBKEY_FILE_BYTES: u64 = 256;

/// Why a set of trust anchors could not be built. Each variant names the file
/// at fault, because "the key you pinned is bad" must never be confusable
/// with "the token's issuer is not trusted".
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrustAnchorError {
    /// No anchor was supplied. A trust set must never be empty: an empty set
    /// would trust nobody, and the caller would be one `if` away from
    /// treating "nothing pinned" as "anything goes".
    #[error("no issuer public key was supplied")]
    Empty,
    #[error("could not read issuer public key file ({path}): {reason}")]
    Unreadable { path: String, reason: String },
    #[error(
        "issuer public key file ({path}) is larger than {MAX_PUBKEY_FILE_BYTES} bytes; \
         expected one line of hex"
    )]
    TooLarge { path: String },
    #[error("issuer public key file ({path}) is not valid hex: {reason}")]
    NotHex { path: String, reason: String },
    #[error(
        "issuer public key file ({path}) must hold 32 bytes (64 hex characters), got {got} bytes"
    )]
    WrongLength { path: String, got: usize },
    #[error("issuer public key in {path} is not a valid Ed25519 public key")]
    NotAPublicKey { path: String },
    #[error("issuer public key in {path} is a weak key (small-order point) and cannot be trusted")]
    WeakKey { path: String },
}

/// A token's issuer is not among the pinned anchors. Its own type, so a caller
/// that only checks the issuer (see
/// [`crate::scope::ScopeToken::check_issuer`]) has exactly one failure to
/// handle and no catch-all arm to get wrong.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error(
    "scope token was issued by {issuer}, which is not one of the pinned issuer public keys \
     (--issuer-pubkey)"
)]
pub struct UntrustedIssuer {
    /// [`issuer_fingerprint`] of the key that signed the token.
    pub issuer: String,
}

/// A non-empty set of Ed25519 issuer public keys, each checked to be a real,
/// non-weak key. The only way to obtain one is through [`Self::from_keys`] or
/// [`Self::from_files`], so holding a `TrustAnchors` means someone chose these
/// keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchors {
    keys: Vec<[u8; 32]>,
}

impl TrustAnchors {
    /// Builds a set from raw key bytes. Duplicates collapse; order is kept.
    /// Fails on an empty input and on any key that is not a valid, non-weak
    /// Ed25519 public key.
    pub fn from_keys(keys: impl IntoIterator<Item = [u8; 32]>) -> Result<Self, TrustAnchorError> {
        Self::collect(keys.into_iter().map(|key| (key, "<key>".to_string())))
    }

    /// Reads each file as one line of hex (the format `colonia keygen` writes
    /// to `issuer.pub`) and builds the set. A bad file fails the whole call
    /// and names that file; nothing is skipped silently.
    pub fn from_files<P: AsRef<Path>>(paths: &[P]) -> Result<Self, TrustAnchorError> {
        let mut parsed = Vec::with_capacity(paths.len());
        for path in paths {
            let path = path.as_ref();
            parsed.push((read_pubkey_file(path)?, path.display().to_string()));
        }
        Self::collect(parsed)
    }

    fn collect(
        keys: impl IntoIterator<Item = ([u8; 32], String)>,
    ) -> Result<Self, TrustAnchorError> {
        let mut out: Vec<[u8; 32]> = Vec::new();
        for (key, origin) in keys {
            let verifying =
                VerifyingKey::from_bytes(&key).map_err(|_| TrustAnchorError::NotAPublicKey {
                    path: origin.clone(),
                })?;
            if verifying.is_weak() {
                return Err(TrustAnchorError::WeakKey { path: origin });
            }
            if !out.contains(&key) {
                out.push(key);
            }
        }
        if out.is_empty() {
            return Err(TrustAnchorError::Empty);
        }
        Ok(Self { keys: out })
    }

    /// True when `issuer_pubkey` is, byte for byte, one of the anchors.
    ///
    /// The comparison is on the raw 32 bytes, not on the curve point they
    /// decode to. A token that spells the same key in a non-canonical way does
    /// not match, and is refused: failing closed is the point. Public keys are
    /// not secret, so a plain comparison is fine.
    pub fn contains(&self, issuer_pubkey: &[u8; 32]) -> bool {
        self.keys.contains(issuer_pubkey)
    }

    /// Fingerprints of every anchor, in the order they were given.
    pub fn fingerprints(&self) -> Vec<String> {
        self.keys.iter().map(issuer_fingerprint).collect()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Always false: the constructors refuse an empty set. Present so
    /// `len()` does not trip the usual lint, and so a caller can state the
    /// invariant in an assertion.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// A short, stable, non-secret name for an issuer key: `sha256:` followed by
/// the lowercase hex SHA-256 of the 32 public-key bytes. It is what appears in
/// error messages, the run banner and `run-summary.json`, so an operator can
/// compare "who signed this" with "who I pinned" without reading 64 hex
/// characters of key.
pub fn issuer_fingerprint(issuer_pubkey: &[u8; 32]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(issuer_pubkey)))
}

fn read_pubkey_file(path: &Path) -> Result<[u8; 32], TrustAnchorError> {
    let shown = || path.display().to_string();
    let unreadable = |e: std::io::Error| TrustAnchorError::Unreadable {
        path: shown(),
        reason: e.to_string(),
    };
    // Only a regular file is a key file. The kind is checked on the path
    // *before* opening it: opening a FIFO for reading blocks until a writer
    // shows up, which would hang the process on a mistyped path. A device such
    // as /dev/zero would never end. The kind is checked again on the open
    // handle, so a path swapped between the two steps is still caught.
    let not_a_file = || TrustAnchorError::Unreadable {
        path: shown(),
        reason: "not a regular file".to_string(),
    };
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(not_a_file());
    }
    let file = std::fs::File::open(path).map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(not_a_file());
    }
    let mut text = String::new();
    file.take(MAX_PUBKEY_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(unreadable)?;
    if text.len() as u64 > MAX_PUBKEY_FILE_BYTES {
        return Err(TrustAnchorError::TooLarge { path: shown() });
    }
    let bytes = hex::decode(text.trim()).map_err(|e| TrustAnchorError::NotHex {
        path: shown(),
        reason: e.to_string(),
    })?;
    let got = bytes.len();
    bytes
        .try_into()
        .map_err(|_| TrustAnchorError::WrongLength { path: shown(), got })
}

#[cfg(test)]
mod tests;
