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

/// Proves a finding by replaying the literal HTTP request/response pair
/// that demonstrated it — e.g. `GET /.git/HEAD` returning a real Git ref.
///
/// Replaying an exchange only re-validates that specific recorded exchange —
/// never any external, out-of-band claim a Finding's evidence might separately
/// reference (for example a CVE / advisory-database match stored alongside the
/// exchange). Future evidence shapes that combine a replayable HTTP capture
/// with an external attribution must keep that boundary explicit.
///
/// Evidence encoding is `request || NUL || response`. That is safe for
/// Milestone 1 HTTP text (and kept stable for `colonia-verify --replay`),
/// but it is **not** used by [`RawExchangeProof`] — binary wire payloads
/// routinely embed `0x00`.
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
        // response="c" must hash differently. Safe only because HTTP
        // request/response text in this pipeline does not carry interior
        // NULs; see [`RawExchangeProof`] for length-prefixed framing.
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

/// Proves a finding by recording a single **non-HTTP** request/response
/// exchange that demonstrated it.
///
/// # Why this exists (Milestone 2)
/// [`HttpReplayProof`] is honest only when the confirming exchange really
/// was HTTP **and** the confirming signal lives in something
/// `colonia-verify --replay` can re-check (today: response **bodies**).
/// DNS TXT lookups (`WeakDnsHygiene`), TLS handshake observations
/// (`WeakTlsConfiguration`), raw TCP probes (`UnauthenticatedNetworkService`),
/// version-banner / CVE-attribution captures (`VulnerableSoftwareVersion`
/// — confirming signal is a `Server:` **header**, with CVE IDs as scan-time
/// attribution), and **sqlmap scan evidence** (`VulnClass::SqlInjection`:
/// request = `SqlmapScanConfig` JSON, response = `SqlmapScanResult` JSON)
/// are not a fit. Stuffing those into `HttpReplayProof` would lie to
/// `--replay`.
///
/// # Framing — length-prefixed, not NUL-delimited
/// Request and response are opaque byte strings framed as:
///
/// ```text
/// u32_le(request_len) || request || u32_le(response_len) || response
/// ```
///
/// A bare NUL delimiter is **unsafe** here: TLS leaf DER, MongoDB BSON /
/// OP_MSG, and Redis RESP all legitimately embed `0x00`. Length prefixes
/// make the split unambiguous regardless of content. Fields are [`Vec<u8>`]
/// (not [`String`]) for the same reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawExchangeProof {
    pub request: Vec<u8>,
    pub response: Vec<u8>,
}

impl RawExchangeProof {
    /// Convenience for UTF-8 textual exchanges (DNS TXT summaries, signal-
    /// only unauth confirmations, TLS observation JSON).
    pub fn from_utf8_exchange(request: impl Into<String>, response: impl Into<String>) -> Self {
        Self {
            request: request.into().into_bytes(),
            response: response.into().into_bytes(),
        }
    }

    /// Inverse of [`Proof::evidence_bytes`] for this type. Rejects truncated
    /// or overlong blobs rather than silently mis-splitting.
    pub fn from_evidence_bytes(bytes: &[u8]) -> Result<Self, RawExchangeDecodeError> {
        let (req_len, rest) = read_u32_len_prefix(bytes)?;
        if rest.len() < req_len {
            return Err(RawExchangeDecodeError::Truncated {
                needed: req_len,
                available: rest.len(),
            });
        }
        let (request, rest) = rest.split_at(req_len);
        let (resp_len, rest) = read_u32_len_prefix(rest)?;
        if rest.len() != resp_len {
            return Err(RawExchangeDecodeError::LengthMismatch {
                declared: resp_len,
                remaining: rest.len(),
            });
        }
        Ok(Self {
            request: request.to_vec(),
            response: rest.to_vec(),
        })
    }
}

fn read_u32_len_prefix(bytes: &[u8]) -> Result<(usize, &[u8]), RawExchangeDecodeError> {
    if bytes.len() < 4 {
        return Err(RawExchangeDecodeError::Truncated {
            needed: 4,
            available: bytes.len(),
        });
    }
    let len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    Ok((len, &bytes[4..]))
}

/// Why [`RawExchangeProof::from_evidence_bytes`] rejected a blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawExchangeDecodeError {
    Truncated { needed: usize, available: usize },
    LengthMismatch { declared: usize, remaining: usize },
}

impl std::fmt::Display for RawExchangeDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated { needed, available } => {
                write!(
                    f,
                    "raw-exchange evidence truncated: needed {needed} bytes, have {available}"
                )
            }
            Self::LengthMismatch {
                declared,
                remaining,
            } => {
                write!(
                    f,
                    "raw-exchange evidence length mismatch: declared {declared}, remaining {remaining}"
                )
            }
        }
    }
}

impl std::error::Error for RawExchangeDecodeError {}

impl Proof for RawExchangeProof {
    fn kind(&self) -> &'static str {
        "raw-exchange"
    }

    fn evidence_bytes(&self) -> Vec<u8> {
        // Length-prefixed framing (little-endian u32 lengths). Deliberately
        // *not* NUL-delimited: see the type-level docs.
        let req_len = u32::try_from(self.request.len()).expect("request fits in u32");
        let resp_len = u32::try_from(self.response.len()).expect("response fits in u32");
        let mut bytes = Vec::with_capacity(8 + self.request.len() + self.response.len());
        bytes.extend_from_slice(&req_len.to_le_bytes());
        bytes.extend_from_slice(&self.request);
        bytes.extend_from_slice(&resp_len.to_le_bytes());
        bytes.extend_from_slice(&self.response);
        bytes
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
    fn raw_exchange_kind_differs_from_http_replay() {
        let http = HttpReplayProof {
            request: "GET / HTTP/1.1".into(),
            response: "HTTP/1.1 200".into(),
        };
        let raw = RawExchangeProof::from_utf8_exchange("GET / HTTP/1.1", "HTTP/1.1 200");
        assert_ne!(http.kind(), raw.kind());
        assert_eq!(raw.kind(), "raw-exchange");
        // Encodings must differ: length-prefixed vs NUL-delimited.
        assert_ne!(http.evidence_bytes(), raw.evidence_bytes());
    }

    #[test]
    fn raw_exchange_length_prefix_round_trips_with_embedded_nul() {
        // NUL-delimited framing would mis-split or collide on these pairs.
        let original = RawExchangeProof {
            request: b"DNS TXT\x00example.com".to_vec(),
            response: b"v=spf1\x00include:_spf.example.com".to_vec(),
        };
        let encoded = original.evidence_bytes();
        let decoded =
            RawExchangeProof::from_evidence_bytes(&encoded).expect("length-prefixed decode");
        assert_eq!(decoded.request, original.request);
        assert_eq!(decoded.response, original.response);

        // Distinct pairs that would collide under first-NUL split must hash
        // differently under length-prefixed framing.
        let a = RawExchangeProof {
            request: b"a\0b".to_vec(),
            response: b"c".to_vec(),
        };
        let b = RawExchangeProof {
            request: b"a".to_vec(),
            response: b"\0bc".to_vec(),
        };
        assert_ne!(
            a.evidence_bytes(),
            b.evidence_bytes(),
            "length-prefixed framing must not collide across an interior NUL boundary"
        );
        assert_eq!(
            RawExchangeProof::from_evidence_bytes(&a.evidence_bytes()).unwrap(),
            a
        );
        assert_eq!(
            RawExchangeProof::from_evidence_bytes(&b.evidence_bytes()).unwrap(),
            b
        );
    }

    #[test]
    fn raw_exchange_rejects_truncated_evidence() {
        let proof = RawExchangeProof {
            request: b"hello".to_vec(),
            response: b"world".to_vec(),
        };
        let bytes = proof.evidence_bytes();
        assert!(RawExchangeProof::from_evidence_bytes(&bytes[..7]).is_err());
    }
}
