//! Proof types. A [`Proof`] is evidence, beyond a validator's initial
//! [`crate::validator_contract::Candidate`], that a finding is real and
//! reproducible.

/// Something that can prove a [`crate::finding::Finding`] is real.
///
/// # Design note
/// This trait is intentionally kept open for more implementations than
/// [`HttpReplayProof`]. A planned second implementation, `EvmForkProof`
/// (proving on-chain-adjacent findings by replaying against a forked EVM
/// state), is a **later milestone** and is deliberately **not** implemented
/// here — do not add a stub or placeholder for it; add the real
/// implementation when that milestone starts.
pub trait Proof {
    /// A short, stable, human-and-machine-readable tag for this proof type,
    /// e.g. `"http-replay"`. Used for dispatch/deserialization by consumers
    /// of [`crate::artifact::SignedArtifact`]; must be unique per `Proof`
    /// implementation and must never change once in use — anything that
    /// persisted an artifact is relying on it staying stable.
    fn kind(&self) -> &'static str;
    /// The exact bytes that get SHA-256 hashed and signed in a
    /// [`crate::artifact::SignedArtifact`]. Two calls on an unchanged value
    /// must return byte-identical output — this is a correctness
    /// requirement, not a style preference, because it is what makes the
    /// artifact's signature independently re-verifiable later.
    fn evidence_bytes(&self) -> Vec<u8>;
    /// A short, human-readable summary (e.g. for a CLI or report). Not part
    /// of the signed evidence, and may change across versions freely.
    fn describe(&self) -> String;
}

/// Proves a finding by replaying the literal HTTP request/response pair
/// that demonstrated it — e.g. `GET /.git/HEAD` returning a real Git ref.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReplayProof {
    pub request: String,
    pub response: String,
}

impl Proof for HttpReplayProof {
    fn kind(&self) -> &'static str {
        "http-replay"
    }

    fn evidence_bytes(&self) -> Vec<u8> {
        // Concatenated with an explicit NUL separator so that (request,
        // response) pairs can't collide with each other across the
        // boundary, e.g. request="a", response="bc" vs. request="ab",
        // response="c" must hash differently.
        let mut bytes = Vec::with_capacity(self.request.len() + self.response.len() + 1);
        bytes.extend_from_slice(self.request.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(self.response.as_bytes());
        bytes
    }

    fn describe(&self) -> String {
        format!(
            "HTTP replay proof ({} byte request, {} byte response)",
            self.request.len(),
            self.response.len()
        )
    }
}
