//! Proof types. A [`Proof`] is evidence, beyond a validator's initial
//! [`crate::validator_contract::Candidate`], that a finding is real and
//! reproducible.

/// Something that can prove a [`crate::finding::Finding`] is real.
///
/// # Design note
/// This trait is intentionally kept open for more implementations than
/// [`HttpReplayProof`]. Milestone 2 adds [`RawExchangeProof`] for non-HTTP
/// single exchanges (DNS TXT, TLS handshake observation, raw TCP probes).
/// A further implementation, `EvmForkProof` (proving on-chain-adjacent
/// findings by replaying against a forked EVM state), is a **later
/// milestone** and is deliberately **not** implemented here — do not add a
/// stub or placeholder for it; add the real implementation when that
/// milestone starts.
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

/// Shared `request || NUL || response` encoding used by both
/// [`HttpReplayProof`] and [`RawExchangeProof`]. Kept identical so a
/// consumer that only needs the signed blob can split on the first NUL
/// without caring which proof kind produced it.
fn exchange_evidence_bytes(request: &str, response: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(request.len() + response.len() + 1);
    bytes.extend_from_slice(request.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(response.as_bytes());
    bytes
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
        exchange_evidence_bytes(&self.request, &self.response)
    }

    fn describe(&self) -> String {
        format!(
            "HTTP replay proof ({} byte request, {} byte response)",
            self.request.len(),
            self.response.len()
        )
    }
}

/// Proves a finding by recording a single **non-HTTP** request/response
/// exchange that demonstrated it.
///
/// # Why this exists (Milestone 2)
/// [`HttpReplayProof`] is honest only when the confirming exchange really
/// was HTTP. DNS TXT lookups (`WeakDnsHygiene`), TLS handshake observations
/// (`WeakTlsConfiguration`), and raw TCP probes (`UnauthenticatedNetworkService`
/// for Redis/Mongo — and Elasticsearch packaged the same way for one
/// class-wide evidence shape) are not HTTP. Stuffing those into
/// `HttpReplayProof` would lie to `colonia-verify --replay`, which only
/// knows how to re-GET `http-replay` evidence.
///
/// This type is deliberately minimal: the same request/response string
/// pair and NUL-separated evidence encoding as [`HttpReplayProof`], with a
/// distinct stable `kind` (`"raw-exchange"`). No protocol enum, no binary
/// framing layer — those would be infrastructure for hypothetical future
/// needs beyond what these two (plus TLS) classes require today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawExchangeProof {
    pub request: String,
    pub response: String,
}

impl Proof for RawExchangeProof {
    fn kind(&self) -> &'static str {
        "raw-exchange"
    }

    fn evidence_bytes(&self) -> Vec<u8> {
        exchange_evidence_bytes(&self.request, &self.response)
    }

    fn describe(&self) -> String {
        format!(
            "raw exchange proof ({} byte request, {} byte response)",
            self.request.len(),
            self.response.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_and_raw_exchange_share_evidence_layout_but_not_kind() {
        let http = HttpReplayProof {
            request: "GET / HTTP/1.1".into(),
            response: "HTTP/1.1 200".into(),
        };
        let raw = RawExchangeProof {
            request: "GET / HTTP/1.1".into(),
            response: "HTTP/1.1 200".into(),
        };
        assert_eq!(http.evidence_bytes(), raw.evidence_bytes());
        assert_ne!(http.kind(), raw.kind());
        assert_eq!(raw.kind(), "raw-exchange");
    }
}
