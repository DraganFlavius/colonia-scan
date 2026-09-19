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
