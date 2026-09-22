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
/// # Architectural choice: flat, exhaustive enum (not an open `check_id`)
/// This stays a closed Rust enum on purpose, even though Milestone 2 alone
/// roughly doubles its size and later milestones will add more. Exhaustive
/// `match` is a real safety property in this codebase: `colonia-prover`
/// dispatches proof paths by `VulnClass`, and `colonia-cli` reports by
/// name. An open shape such as `{ category, check_id: &'static str }`
/// would let a new mechanism land without a proof path or a display name
/// ever being written — the compiler would not complain. The deliberate
/// friction of updating every exhaustive match when a class is added is
/// the point: forgetting is a compile error, not a silent omission at
/// scan time. See `CONTRACT.md` for the full rationale and the rejected
/// alternative.
///
/// Adding a variant is a deliberate, reviewed change to this enum — not
/// something a caller can improvise with a string.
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

    // ---- Milestone 2: response hygiene ----
    /// One or more expected security response headers (CSP, HSTS,
    /// `X-Content-Type-Options`, `X-Frame-Options`, …) are missing or
    /// weak on an HTTP response.
    MissingSecurityHeaders,
    /// A `Set-Cookie` lacks required hardening attributes (`Secure`,
    /// `HttpOnly`, and/or `SameSite`).
    InsecureCookie,
    /// CORS allows a reflected (or otherwise attacker-controlled) `Origin`
    /// together with credentials — the dangerous combination, not a lone
    /// `Access-Control-Allow-Origin: *`.
    CorsMisconfiguration,
    /// Framing is not denied (missing/weak `X-Frame-Options` / CSP
    /// `frame-ancestors`), enabling clickjacking.
    ClickjackingExposure,
    /// An HTTP redirect follows a caller-controlled destination without
    /// an allow-list check (open redirect).
    OpenRedirect,

    // ---- Milestone 2: known-path exposure ----
    /// A secret or config file (e.g. `.env`) is reachable over HTTP.
    ExposedSecretFile,
    /// A backup / dump file (e.g. `*.sql.bak`) is reachable over HTTP.
    ExposedBackupFile,
    /// An admin UI (e.g. phpMyAdmin login) is reachable without being
    /// intentionally published.
    ExposedAdminPanel,
    /// API documentation UI (e.g. Swagger UI) is reachable on a host that
    /// should not expose it.
    ExposedApiDocumentation,
    /// A directory listing (autoindex) is enabled where it should not be.
    DirectoryListingEnabled,

    // ---- Milestone 2: DNS / TLS / network ----
    /// SPF and/or DMARC TXT records are missing, or SPF uses `+all` /
    /// unqualified `all` (pass for any sender). Softfail (`~all`) is treated
    /// as an intentional, acceptable policy and is **not** flagged. DMARC
    /// `p=none` (monitor-only) is flagged as too weak.
    WeakDnsHygiene,
    /// TLS is offered with a weak protocol version (TLS 1.0 / 1.1) or with
    /// certificate properties that fail trust / expiry checks (expired,
    /// expiring soon, self-signed, or chain validation failure). Cipher-suite
    /// inspection is deliberately out of scope for this checker — the
    /// rustls/reqwest stack already in use does not surface a negotiated
    /// cipher identifier without a new dependency.
    WeakTlsConfiguration,
    /// A network service (e.g. Redis, MongoDB) accepts connections without
    /// authentication.
    UnauthenticatedNetworkService,

    // ---- Milestone 3: XSS / SSTI / version banners ----
    /// User-controlled input is echoed into an HTML response without
    /// escaping (reflected XSS). Detector and probe-marker details stay
    /// validator-internal — not a shared colonia-common probe type.
    ReflectedXss,
    /// User-controlled input is interpolated into a server-side template
    /// *source* before render (textbook SSTI, e.g. CWE-1336). Probe markers
    /// (safe arithmetic only) stay validator-internal, separate from XSS.
    ServerSideTemplateInjection,
    /// A response advertises a software version string that matches either a
    /// live NVD CVE API 2.0 CPE query (`source = "nvd-api"`, when
    /// `NVD_API_KEY` is set) or a curated hardcoded row
    /// (`source = "colonia-hardcoded-known-cves"`). Matched CVE IDs, the
    /// source label, and the raw banner travel in `evidence.extra` — no
    /// vendor-specific request/response types here.
    VulnerableSoftwareVersion,

    // ---- Milestone 3: SQL injection (active exploitation via sqlmap) ----
    /// A request parameter is confirmed injectable (SQL injection). Proving
    /// this class delegates an **active** action to sqlmap and therefore
    /// requires both [`crate::scope::assert_in_scope`] and
    /// [`crate::scope::assert_active_exploitation_authorized`] — see
    /// `sqlmap_contract` and `CONTRACT.md`.
    SqlInjection,
}

impl VulnClass {
    /// Stable wire / summary name for this variant (`"ExposedGit"`, …).
    pub fn name(self) -> &'static str {
        match self {
            Self::ExposedGit => "ExposedGit",
            Self::SubdomainTakeover => "SubdomainTakeover",
            Self::MissingSecurityHeaders => "MissingSecurityHeaders",
            Self::InsecureCookie => "InsecureCookie",
            Self::CorsMisconfiguration => "CorsMisconfiguration",
            Self::ClickjackingExposure => "ClickjackingExposure",
            Self::OpenRedirect => "OpenRedirect",
            Self::ExposedSecretFile => "ExposedSecretFile",
            Self::ExposedBackupFile => "ExposedBackupFile",
            Self::ExposedAdminPanel => "ExposedAdminPanel",
            Self::ExposedApiDocumentation => "ExposedApiDocumentation",
            Self::DirectoryListingEnabled => "DirectoryListingEnabled",
            Self::WeakDnsHygiene => "WeakDnsHygiene",
            Self::WeakTlsConfiguration => "WeakTlsConfiguration",
            Self::UnauthenticatedNetworkService => "UnauthenticatedNetworkService",
            Self::ReflectedXss => "ReflectedXss",
            Self::ServerSideTemplateInjection => "ServerSideTemplateInjection",
            Self::VulnerableSoftwareVersion => "VulnerableSoftwareVersion",
            Self::SqlInjection => "SqlInjection",
        }
    }

    /// Mechanism family this class belongs to. Used by `run-summary.json`
    /// for grouped counts; the enum itself stays flat (see module docs).
    pub fn mechanism_family(self) -> &'static str {
        match self {
            Self::ExposedGit => "exposed-git",
            Self::SubdomainTakeover => "subdomain-takeover",
            Self::MissingSecurityHeaders
            | Self::InsecureCookie
            | Self::CorsMisconfiguration
            | Self::ClickjackingExposure
            | Self::OpenRedirect => "response-hygiene",
            Self::ExposedSecretFile
            | Self::ExposedBackupFile
            | Self::ExposedAdminPanel
            | Self::ExposedApiDocumentation
            | Self::DirectoryListingEnabled => "known-path-exposure",
            Self::WeakDnsHygiene => "dns-hygiene",
            Self::WeakTlsConfiguration => "tls-health",
            Self::UnauthenticatedNetworkService => "unauthenticated-network-service",
            Self::ReflectedXss => "reflected-xss",
            Self::ServerSideTemplateInjection => "server-side-template-injection",
            Self::VulnerableSoftwareVersion => "vulnerable-software-version",
            Self::SqlInjection => "sql-injection",
        }
    }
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
