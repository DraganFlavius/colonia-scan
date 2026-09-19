//! Types describing a single discovered vulnerability instance and the raw
//! evidence backing it. A [`Finding`] is deliberately "just data" — it
//! carries no logic and makes no trust claims about itself; trust comes from
//! whatever wraps it (see [`crate::artifact::SignedArtifact`]).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// The class of vulnerability a [`Finding`] represents.
///
/// This is a closed set for Milestone 1. Adding a new vuln class is a
/// deliberate, reviewed change to this enum, not something a caller can do
/// by passing an arbitrary string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VulnClass {
    /// A DNS record (typically a CNAME) points at a de-provisioned or
    /// otherwise unclaimed third-party service, allowing an attacker to
    /// claim that service and serve content under the victim's domain.
    SubdomainTakeover,
    /// A `.git` (or similar VCS metadata) directory is reachable and
    /// readable over HTTP(S), potentially leaking source code, history, or
    /// secrets.
    ExposedGit,
}

/// How serious a [`Finding`] is, ordered from least to most severe. Derives
/// `Ord` so findings can be sorted/prioritized directly by severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// A single discovered, evidenced vulnerability instance.
///
/// # Invariants
/// - `id` is generated once, at draft time, and is stable across the
///   recon -> validate -> prove -> verify pipeline for the same underlying
///   issue. It must never be regenerated on re-serialization or when the
///   finding is later confirmed/proven.
/// - `target` is the exact host the vulnerability was observed on — never a
///   wildcard or pattern.
/// - `discovered_at` is when this finding was first drafted, not when it was
///   later confirmed or proven.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: Uuid,
    pub target: String,
    pub vuln_class: VulnClass,
    pub severity: Severity,
    pub discovered_at: DateTime<Utc>,
    pub evidence: Evidence,
}

/// Raw evidence backing a [`Finding`].
///
/// `extra` is an open-ended bag for vuln-class-specific details (e.g. the
/// matched CNAME chain, or the exact fingerprint that matched) that don't
/// warrant their own top-level, strongly-typed field. Prefer adding a real
/// field over stuffing something load-bearing into `extra` if downstream
/// code needs to depend on it.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Evidence {
    pub raw_request: Option<String>,
    pub raw_response: Option<String>,
    #[serde(default)]
    pub extra: Value,
}
