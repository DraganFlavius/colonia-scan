//! Small serde helper for this crate's fixed-size byte-array fields
//! (`[u8; 32]` / `[u8; 64]`, used for Ed25519 keys, signatures, and SHA-256
//! hashes).
//!
//! serde's built-in blanket `Serialize`/`Deserialize` impls for arrays only
//! cover lengths up to 32, so a `[u8; 64]` (an Ed25519 signature) cannot
//! derive directly. Pulling in a whole extra crate (e.g. `serde-big-array`)
//! for this one ~15-line helper isn't worth the added dependency, so it
//! lives here instead. Apply with `#[serde(with = "crate::serde_support")]`
//! on any `[u8; N]` field in this crate, regardless of `N`, so every
//! fixed-size byte array is (de)serialized the same way.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub fn serialize<S, const N: usize>(bytes: &[u8; N], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    bytes.as_slice().serialize(serializer)
}

pub fn deserialize<'de, D, const N: usize>(deserializer: D) -> Result<[u8; N], D::Error>
where
    D: Deserializer<'de>,
{
    let bytes: Vec<u8> = Vec::deserialize(deserializer)?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| D::Error::custom(format!("expected exactly {N} bytes, got {len}")))
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize)]
    struct Wrapper {
        #[serde(with = "crate::serde_support")]
        bytes: [u8; 64],
    }

    /// A too-short byte array must be rejected as a clean `serde_json`
    /// error, not a panic — this is exactly the input shape an attacker
    /// controls when a `ScopeToken` or `SignedArtifact` is deserialized
    /// from untrusted JSON.
    #[test]
    fn too_short_array_is_a_clean_error_not_a_panic() {
        let short_array: Vec<u8> = (0u8..63).collect();
        let json = serde_json::json!({ "bytes": short_array }).to_string();

        let result = std::panic::catch_unwind(|| serde_json::from_str::<Wrapper>(&json));

        let err = result
            .expect("deserialization must not panic")
            .expect_err("63 bytes must not satisfy a [u8; 64] field");
        assert!(
            err.to_string()
                .contains("expected exactly 64 bytes, got 63"),
            "unexpected error message: {err}"
        );
    }

    /// A too-long byte array must likewise be rejected cleanly, not panic.
    #[test]
    fn too_long_array_is_a_clean_error_not_a_panic() {
        let long_array: Vec<u8> = (0u8..=64).collect(); // 65 bytes
        let json = serde_json::json!({ "bytes": long_array }).to_string();

        let result = std::panic::catch_unwind(|| serde_json::from_str::<Wrapper>(&json));

        let err = result
            .expect("deserialization must not panic")
            .expect_err("65 bytes must not satisfy a [u8; 64] field");
        assert!(
            err.to_string()
                .contains("expected exactly 64 bytes, got 65"),
            "unexpected error message: {err}"
        );
    }
}
