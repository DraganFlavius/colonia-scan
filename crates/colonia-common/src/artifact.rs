//! A [`SignedArtifact`] is the final, portable output of the Colonia
//! pipeline: a finding, its proof's evidence, and an Ed25519 signature over
//! a SHA-256 hash of that evidence — all in one JSON-serializable bundle
//! that can be handed to a third party for independent verification.

use ed25519_dalek::{Signature, SignatureError, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::finding::Finding;
use crate::proof::Proof;

/// A finding plus its proof's evidence plus a signature binding them
/// together.
///
/// # Invariants
/// - `evidence_sha256` must always equal `SHA256(proof_evidence)`. Callers
///   must not construct one of these by hand with mismatched fields —
///   always go through [`SignedArtifact::sign`].
/// - `signature` is an Ed25519 signature over `evidence_sha256` (the
///   32-byte hash, not the raw evidence and not the finding) by the
///   prover's signing key.
/// - [`SignedArtifact::verify`] is the only way this type should ever be
///   trusted; deserializing one from JSON does not imply it is authentic,
///   exactly like [`crate::scope::ScopeToken`].
///
/// Milestone 1 used only [`crate::proof::HttpReplayProof`]. Milestone 2
/// also represents [`crate::proof::RawExchangeProof`] via the same opaque
/// `proof_kind` / `proof_evidence` fields. The two kinds use **different**
/// evidence encodings (NUL-delimited HTTP text vs length-prefixed opaque
/// bytes) — consumers must branch on `proof_kind` before parsing.
///
/// # What `signature` covers — and, just as importantly, what it doesn't
/// `signature` is computed over `evidence_sha256` **only** (32 bytes) — not
/// over `finding`, `proof_kind`, or `signer_pubkey`. [`SignedArtifact::verify`]
/// therefore proves exactly two things: (1) `evidence_sha256` really is
/// `SHA256(proof_evidence)`, and (2) that hash was really signed by
/// `signer_pubkey`. It proves **nothing** about `finding` — a
/// `SignedArtifact` with its `finding.severity`, `finding.target`, or any
/// other `finding` field silently swapped for something else still passes
/// `.verify()` unchanged, because nothing about `finding` ever entered the
/// signature computation.
///
/// This is why `colonia-prover` additionally writes a **detached** signature
/// (`artifact-{finding_id}.sig`) over the entire raw JSON file's bytes when
/// it persists an artifact to disk — that second signature is what actually
/// covers `finding` (and everything else in the document). The two
/// signatures are **not redundant**; they cover disjoint things:
///
/// | Signature | Covers | Catches tampering with |
/// |---|---|---|
/// | `signature` (this field, checked by [`SignedArtifact::verify`]) | `evidence_sha256` only | `proof_evidence` (via the hash check) |
/// | `colonia-prover`'s detached `.sig` file | the whole serialized JSON document | `finding`, `proof_kind`, `signer_pubkey`, **and** `proof_evidence`/`evidence_sha256` |
///
/// **Consequence for anything that consumes a persisted artifact (starting
/// with `colonia-verify`): calling [`SignedArtifact::verify`] alone is not
/// sufficient to trust a `finding`'s contents.** Whenever both the `.json`
/// and detached `.sig` file are available, both must be checked — see
/// `colonia-prover`'s `read_and_verify_artifact_files`, which does exactly
/// that and is the reference implementation to call or mirror. `.verify()`
/// by itself is only meaningful in isolation (e.g. checking an in-memory
/// `SignedArtifact` that was never round-tripped through a file, where
/// there's no `finding` field materialized outside this struct for anything
/// to have tampered with independently).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedArtifact {
    pub finding: Finding,
    /// [`Proof::kind`] of the proof this artifact was signed with.
    pub proof_kind: String,
    /// The proof's own evidence bytes, stored verbatim so
    /// `evidence_sha256` can be independently re-derived and checked rather
    /// than trusted from the producer.
    pub proof_evidence: Vec<u8>,
    /// SHA-256 hash of `proof_evidence`.
    #[serde(with = "crate::serde_support")]
    pub evidence_sha256: [u8; 32],
    /// Ed25519 signature over `evidence_sha256`, by the prover.
    #[serde(with = "crate::serde_support")]
    pub signature: [u8; 64],
    /// The prover's public key, so verification is self-contained and does
    /// not require a side channel to learn who signed this.
    #[serde(with = "crate::serde_support")]
    pub signer_pubkey: [u8; 32],
}

/// Everything that can go wrong verifying a [`SignedArtifact`].
#[derive(Debug, Error)]
pub enum ArtifactError {
    #[error("signer public key bytes are not a valid Ed25519 public key")]
    MalformedSignerKey,
    #[error(
        "evidence_sha256 does not match SHA-256(proof_evidence); artifact evidence was tampered with or corrupted"
    )]
    EvidenceHashMismatch,
    #[error("signature is invalid over evidence_sha256: {0}")]
    InvalidSignature(#[source] SignatureError),
    #[error("failed to (de)serialize artifact JSON: {0}")]
    Json(#[from] serde_json::Error),
}

impl SignedArtifact {
    /// Signs `finding` + `proof` with `signing_key`, producing a
    /// self-contained, independently verifiable artifact.
    pub fn sign(finding: Finding, proof: &dyn Proof, signing_key: &SigningKey) -> Self {
        let proof_evidence = proof.evidence_bytes();
        let evidence_sha256: [u8; 32] = Sha256::digest(&proof_evidence).into();
        let signature = signing_key.sign(&evidence_sha256);
        Self {
            finding,
            proof_kind: proof.kind().to_string(),
            proof_evidence,
            evidence_sha256,
            signature: signature.to_bytes(),
            signer_pubkey: signing_key.verifying_key().to_bytes(),
        }
    }

    /// Verifies both invariants: that `evidence_sha256` really is
    /// `SHA256(proof_evidence)`, and that `signature` really is a valid
    /// Ed25519 signature over `evidence_sha256` by `signer_pubkey`.
    ///
    /// This does **not** verify anything about `finding`, `proof_kind`, or
    /// `signer_pubkey` — see the "What `signature` covers" section on
    /// [`SignedArtifact`]'s own doc comment. A `finding` field silently
    /// swapped for a different one will not cause this to return `Err`.
    /// This also does **not** check scope; it only establishes "the
    /// evidence bytes were not tampered with, or corrupted, after
    /// signing".
    pub fn verify(&self) -> Result<(), ArtifactError> {
        let recomputed: [u8; 32] = Sha256::digest(&self.proof_evidence).into();
        if recomputed != self.evidence_sha256 {
            return Err(ArtifactError::EvidenceHashMismatch);
        }
        let verifying_key = VerifyingKey::from_bytes(&self.signer_pubkey)
            .map_err(|_| ArtifactError::MalformedSignerKey)?;
        let signature = Signature::from_bytes(&self.signature);
        verifying_key
            .verify_strict(&self.evidence_sha256, &signature)
            .map_err(ArtifactError::InvalidSignature)
    }

    /// Serializes this artifact to a JSON string.
    pub fn to_json(&self) -> Result<String, ArtifactError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Deserializes an artifact from a JSON string. This does **not**
    /// verify it — call [`SignedArtifact::verify`] before trusting the
    /// result.
    pub fn from_json(json: &str) -> Result<Self, ArtifactError> {
        Ok(serde_json::from_str(json)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Evidence, Severity, VulnClass};
    use crate::proof::HttpReplayProof;
    use crate::scope::generate_dev_keypair;
    use crate::timestamp::Timestamp;
    use uuid::Uuid;

    fn sample_finding() -> Finding {
        Finding {
            id: Uuid::new_v4(),
            target: "git-exposed.colonia.test".to_string(),
            vuln_class: VulnClass::ExposedGit,
            severity: Severity::High,
            discovered_at: Timestamp::now(),
            evidence: Evidence::default(),
        }
    }

    fn sample_proof() -> HttpReplayProof {
        HttpReplayProof {
            request: "GET /.git/HEAD HTTP/1.1".to_string(),
            response: "ref: refs/heads/master".to_string(),
        }
    }

    #[test]
    fn sign_then_verify_round_trips() {
        let signing_key = generate_dev_keypair();
        let proof = sample_proof();
        let artifact = SignedArtifact::sign(sample_finding(), &proof, &signing_key);
        artifact
            .verify()
            .expect("freshly signed artifact must verify");

        let json = artifact.to_json().expect("artifact must serialize to JSON");
        let round_tripped =
            SignedArtifact::from_json(&json).expect("artifact must deserialize from JSON");
        round_tripped
            .verify()
            .expect("round-tripped artifact must still verify");
    }

    #[test]
    fn flipping_one_evidence_byte_fails_verification() {
        let signing_key = generate_dev_keypair();
        let proof = sample_proof();
        let mut artifact = SignedArtifact::sign(sample_finding(), &proof, &signing_key);
        artifact.proof_evidence[0] ^= 0xFF;

        let err = artifact.verify().unwrap_err();
        assert!(matches!(err, ArtifactError::EvidenceHashMismatch));
    }

    #[test]
    fn tampering_signature_after_signing_fails_verification() {
        let signing_key = generate_dev_keypair();
        let proof = sample_proof();
        let mut artifact = SignedArtifact::sign(sample_finding(), &proof, &signing_key);
        artifact.signature[0] ^= 0xFF;

        let err = artifact.verify().unwrap_err();
        assert!(matches!(err, ArtifactError::InvalidSignature(_)));
    }
}
