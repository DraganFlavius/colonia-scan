//! TLS configuration health checks (Milestone 2 Mechanism 4).
//!
//! Inspects someone else's TLS endpoint the way `colonia-verify` inspects
//! Colonia's own signatures: observe real handshake evidence, then decide.
//!
//! # Dependencies
//! Handshake observation reuses the workspace **reqwest + rustls** stack
//! already pulled in for HTTP (`ClientBuilder::tls_info(true)` → leaf DER +
//! negotiated [`reqwest::tls::Version`]). The only added crate is
//! `x509-parser`, solely to read `notAfter` / issuer / subject from that
//! DER — rustls does not surface calendar expiry on `TlsInfo`.
//!
//! # How self-signed / invalid-chain detection works
//! A validating reqwest client (platform verifier **on**) is tried first.
//! If that handshake fails for a **certificate-trust** reason, a **second,
//! dedicated** client is built with verification deliberately disabled
//! (`tls_danger_accept_invalid_certs` / `tls_danger_accept_invalid_hostnames`)
//! **only** so we can complete the handshake, pull `TlsInfo` leaf DER, and
//! classify self-signed (issuer==subject) vs other untrusted chain. That
//! danger client is constructed inside [`observe_live_handshake`], never
//! returned, never stored, and never used as colonia-validator's general
//! HTTP client. Connection refused / timeout / non-cert errors do **not**
//! take this path — they propagate as errors, not as TLS findings.
//!
//! # Fixtures / tests
//! Live path: `fixtures/tls-health` nginx on **localhost:8543** (self-signed,
//! long-lived leaf — proves handshake + self-signed detection only).
//! Expiry-window / expired-leaf distinctions are covered by unit tests
//! against constructed [`TlsHandshakeObservation`] values (wall-clock must
//! not gate the live fixture). TLS 1.0/1.1 stay synthetic via
//! [`evaluate_tls_health`] — rustls will not negotiate them. Healthy
//! valid-chain zero-findings are likewise constructed (no platform-trusted
//! HTTPS fixture exists in the compose stack).

use std::error::Error;
use std::time::Duration;

use anyhow::{Context, anyhow};
use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::guarded_net::guarded_client_builder;
use colonia_common::net_policy::AddressPolicy;
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::timestamp::Timestamp;
use colonia_common::validator_contract::{Candidate, Confidence};
use reqwest::redirect::Policy;
use reqwest::tls::{TlsInfo, Version as ReqwestTlsVersion};
use uuid::Uuid;
use x509_parser::prelude::*;

/// Flag leaf certificates that expire within this many days (inclusive of
/// already-expired, which uses a separate reason).
pub const EXPIRY_WARN_WITHIN_DAYS: i64 = 30;

pub const REASON_CERT_EXPIRED: &str = "cert_expired";
pub const REASON_CERT_EXPIRES_SOON: &str = "cert_expires_within_30_days";
pub const REASON_CERT_SELF_SIGNED: &str = "cert_self_signed";
pub const REASON_CERT_CHAIN_INVALID: &str = "cert_chain_validation_failed";
pub const REASON_TLS_DEPRECATED_PROTOCOL: &str = "tls_deprecated_protocol";

/// Negotiated TLS protocol version observed on a handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedTlsVersion {
    Tls10,
    Tls11,
    Tls12,
    Tls13,
    Unknown,
}

impl ObservedTlsVersion {
    fn from_reqwest(version: Option<ReqwestTlsVersion>) -> Self {
        match version {
            Some(v) if v == ReqwestTlsVersion::TLS_1_0 => Self::Tls10,
            Some(v) if v == ReqwestTlsVersion::TLS_1_1 => Self::Tls11,
            Some(v) if v == ReqwestTlsVersion::TLS_1_2 => Self::Tls12,
            Some(v) if v == ReqwestTlsVersion::TLS_1_3 => Self::Tls13,
            _ => Self::Unknown,
        }
    }

    /// Stable wire label for evidence / proofs (e.g. `"TLS1.2"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tls10 => "TLS1.0",
            Self::Tls11 => "TLS1.1",
            Self::Tls12 => "TLS1.2",
            Self::Tls13 => "TLS1.3",
            Self::Unknown => "unknown",
        }
    }

    fn is_deprecated(self) -> bool {
        matches!(self, Self::Tls10 | Self::Tls11)
    }
}

/// Evidence gathered from one TLS handshake (live or test-constructed).
///
/// Carries both classification inputs (`self_signed`, `chain_validated`, …)
/// and the **raw** handshake facts a third party can re-check without
/// trusting Colonia's reason strings: issuer/subject/notAfter/protocol
/// plus the leaf certificate DER (PEM via [`TlsHandshakeObservation::leaf_pem`]).
#[derive(Debug, Clone)]
pub struct TlsHandshakeObservation {
    pub negotiated_version: ObservedTlsVersion,
    pub not_after: Timestamp,
    /// `true` when a validating TLS client accepted the chain.
    pub chain_validated: bool,
    /// `true` when leaf issuer DN equals subject DN.
    pub self_signed: bool,
    /// Leaf certificate issuer DN, verbatim from the DER.
    pub issuer: String,
    /// Leaf certificate subject DN, verbatim from the DER.
    pub subject: String,
    /// Leaf certificate as raw DER bytes from `TlsInfo::peer_certificate`.
    pub leaf_der: Vec<u8>,
}

impl TlsHandshakeObservation {
    /// PEM encoding of [`Self::leaf_der`], suitable for `openssl x509 -in`.
    pub fn leaf_pem(&self) -> String {
        der_to_pem(&self.leaf_der)
    }
}

fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        // STANDARD alphabet is ASCII; chunks are valid UTF-8.
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// `assert_in_scope` first, then a live HTTPS handshake against `host`
/// (default port 443). Findings come from [`evaluate_tls_health`].
pub async fn check_tls_health(host: &str, token: &ScopeToken) -> anyhow::Result<Vec<Candidate>> {
    let observation = observe_tls_handshake(host, token).await?;
    Ok(evaluate_tls_health(host, &observation, Timestamp::now()))
}

/// Scoped live handshake capture for provers that need the raw leaf
/// material (PEM / issuer / subject / notAfter / negotiated version), not
/// only the validator's derived `reason` strings.
pub async fn observe_tls_handshake(
    host: &str,
    token: &ScopeToken,
) -> anyhow::Result<TlsHandshakeObservation> {
    assert_in_scope(token, host)?;
    observe_live_handshake(host, token.address_policy()).await
}

/// Pure evaluator used by production after a live observe and by unit tests
/// with constructed observations. Never touches the network.
pub fn evaluate_tls_health(
    host: &str,
    observation: &TlsHandshakeObservation,
    now: Timestamp,
) -> Vec<Candidate> {
    let mut out = Vec::new();
    let warn_deadline = now + colonia_common::timestamp::Duration::days(EXPIRY_WARN_WITHIN_DAYS);
    let raw = raw_handshake_extra(observation);

    if observation.not_after < now {
        out.push(tls_candidate(
            host,
            Severity::High,
            REASON_CERT_EXPIRED,
            merge_extra(
                &raw,
                serde_json::json!({
                    "check": "certificate_expiry",
                    "reason": REASON_CERT_EXPIRED,
                    "now": now.to_rfc3339(),
                }),
            ),
        ));
    } else if observation.not_after <= warn_deadline {
        out.push(tls_candidate(
            host,
            Severity::Medium,
            REASON_CERT_EXPIRES_SOON,
            merge_extra(
                &raw,
                serde_json::json!({
                    "check": "certificate_expiry",
                    "reason": REASON_CERT_EXPIRES_SOON,
                    "warn_within_days": EXPIRY_WARN_WITHIN_DAYS,
                    "now": now.to_rfc3339(),
                }),
            ),
        ));
    }

    if observation.self_signed {
        out.push(tls_candidate(
            host,
            Severity::High,
            REASON_CERT_SELF_SIGNED,
            merge_extra(
                &raw,
                serde_json::json!({
                    "check": "certificate_trust",
                    "reason": REASON_CERT_SELF_SIGNED,
                }),
            ),
        ));
    } else if !observation.chain_validated {
        out.push(tls_candidate(
            host,
            Severity::High,
            REASON_CERT_CHAIN_INVALID,
            merge_extra(
                &raw,
                serde_json::json!({
                    "check": "certificate_trust",
                    "reason": REASON_CERT_CHAIN_INVALID,
                }),
            ),
        ));
    }

    if observation.negotiated_version.is_deprecated() {
        out.push(tls_candidate(
            host,
            Severity::High,
            REASON_TLS_DEPRECATED_PROTOCOL,
            merge_extra(
                &raw,
                serde_json::json!({
                    "check": "protocol_version",
                    "reason": REASON_TLS_DEPRECATED_PROTOCOL,
                }),
            ),
        ));
    }

    out
}

/// Verbatim handshake facts shared across every TLS finding's `evidence.extra`
/// so a client can re-examine the leaf without trusting Colonia's `reason`.
fn raw_handshake_extra(observation: &TlsHandshakeObservation) -> serde_json::Value {
    serde_json::json!({
        "issuer": observation.issuer,
        "subject": observation.subject,
        "not_after": observation.not_after.to_rfc3339(),
        "negotiated_version": observation.negotiated_version.as_str(),
        "chain_validated": observation.chain_validated,
        "self_signed": observation.self_signed,
        "leaf_pem": observation.leaf_pem(),
    })
}

fn merge_extra(raw: &serde_json::Value, specific: serde_json::Value) -> serde_json::Value {
    let mut out = raw.as_object().cloned().unwrap_or_default();
    if let Some(obj) = specific.as_object() {
        for (k, v) in obj {
            out.insert(k.clone(), v.clone());
        }
    }
    serde_json::Value::Object(out)
}

async fn observe_live_handshake(
    host: &str,
    policy: AddressPolicy,
) -> anyhow::Result<TlsHandshakeObservation> {
    let (name, port) = split_host_port(host);
    let url = format!("https://{name}:{port}/");

    // Validating client: platform certificate verification ON (the default).
    let validating = guarded_client_builder(policy)
        .tls_info(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .context("building validating TLS client")?;

    match validating.get(&url).send().await {
        Ok(response) => observation_from_response(response, true),
        Err(err) if looks_like_certificate_failure(&err) => {
            // ------------------------------------------------------------------
            // DELIBERATE, NARROWLY-SCOPED EXCEPTION TO CERTIFICATE VERIFICATION
            // ------------------------------------------------------------------
            // The validating handshake above failed for a certificate-trust
            // reason (self-signed / unknown issuer / hostname mismatch, etc.).
            // To inspect the leaf we must complete *a* handshake. This client
            // turns verification OFF (`tls_danger_accept_invalid_certs` and
            // `tls_danger_accept_invalid_hostnames`) SOLELY for that recovery
            // probe inside `check_tls_health` / `observe_live_handshake`.
            //
            // It is:
            //   - built here ephemerally (not cached, not returned, not shared);
            //   - NEVER used as colonia-validator's general HTTP client;
            //   - NEVER reused by takeover / known-paths / response-hygiene /
            //     exposed-git code paths.
            //
            // Turning verification off here is intentional so we can flag the
            // bad cert — it is not a silent relaxation of Colonia's scanner
            // security posture for ordinary HTTP.
            // ------------------------------------------------------------------
            let accepting = guarded_client_builder(policy)
                .tls_info(true)
                .tls_danger_accept_invalid_certs(true)
                .tls_danger_accept_invalid_hostnames(true)
                .redirect(Policy::none())
                .timeout(Duration::from_secs(15))
                .build()
                .context("building cert-accepting TLS client (tls_health recovery only)")?;
            let response = accepting.get(&url).send().await.with_context(|| {
                format!(
                    "TLS handshake to {url} failed even with invalid-cert acceptance \
                         (original validating error: {err})"
                )
            })?;
            observation_from_response(response, false)
        }
        Err(err) => Err(err).with_context(|| format!("TLS/HTTPS request to {url} failed")),
    }
}

fn observation_from_response(
    response: reqwest::Response,
    chain_validated: bool,
) -> anyhow::Result<TlsHandshakeObservation> {
    let info = response
        .extensions()
        .get::<TlsInfo>()
        .cloned()
        .ok_or_else(|| {
            anyhow!("response missing TlsInfo; ensure ClientBuilder::tls_info(true) is set")
        })?;

    let der = info.peer_certificate().ok_or_else(|| {
        anyhow!("TlsInfo carried no peer certificate after successful TLS handshake")
    })?;
    let leaf = parse_leaf_certificate(der)?;

    Ok(TlsHandshakeObservation {
        negotiated_version: ObservedTlsVersion::from_reqwest(info.version()),
        not_after: leaf.not_after,
        chain_validated,
        self_signed: leaf.self_signed,
        issuer: leaf.issuer,
        subject: leaf.subject,
        leaf_der: der.to_vec(),
    })
}

struct LeafCertFacts {
    not_after: Timestamp,
    self_signed: bool,
    issuer: String,
    subject: String,
}

fn parse_leaf_certificate(der: &[u8]) -> anyhow::Result<LeafCertFacts> {
    let (_, cert) = X509Certificate::from_der(der).context("parsing peer leaf certificate DER")?;
    let not_after = asn1_time_to_utc(&cert.validity().not_after)
        .context("converting certificate notAfter to UTC")?;
    let issuer = cert.issuer().to_string();
    let subject = cert.subject().to_string();
    let self_signed = issuer == subject;
    Ok(LeafCertFacts {
        not_after,
        self_signed,
        issuer,
        subject,
    })
}

fn asn1_time_to_utc(t: &ASN1Time) -> anyhow::Result<Timestamp> {
    // x509-parser 0.18: ASN1Time::timestamp() is seconds since Unix epoch.
    let secs = t.timestamp();
    Timestamp::from_unix_timestamp(secs)
        .map_err(|e| anyhow!("notAfter ({secs} s since epoch) is not representable: {e}"))
}

fn split_host_port(host: &str) -> (&str, u16) {
    // Bracketed IPv6 is out of scope for Milestone 2 hosts; keep simple.
    if let Some((name, port)) = host.rsplit_once(':')
        && !name.is_empty()
        && !name.contains(']')
        && let Ok(port) = port.parse::<u16>()
    {
        return (name, port);
    }
    (host, 443)
}

/// True only when the error chain looks like a *certificate trust* failure.
/// Connection refused, timeouts, DNS failures, and similar must return false
/// so they are not misclassified as TLS hygiene findings.
fn looks_like_certificate_failure(err: &reqwest::Error) -> bool {
    let mut current: Option<&(dyn Error + 'static)> = Some(err);
    while let Some(e) = current {
        let msg = e.to_string().to_ascii_lowercase();
        if msg.contains("certificate")
            || msg.contains("cert ")
            || msg.contains("unknownissuer")
            || msg.contains("unknown issuer")
            || msg.contains("invalidpeer")
            || msg.contains("notvalidforname")
            || msg.contains("webpk")
        {
            return true;
        }
        current = e.source();
    }
    false
}

fn tls_candidate(
    host: &str,
    severity: Severity,
    reason: &str,
    extra: serde_json::Value,
) -> Candidate {
    Candidate {
        finding_draft: Finding {
            id: Uuid::new_v4(),
            target: host.to_string(),
            vuln_class: VulnClass::WeakTlsConfiguration,
            severity,
            discovered_at: Timestamp::now(),
            evidence: Evidence {
                raw_request: Some(format!("TLS handshake inspection ({reason})")),
                raw_response: None,
                extra,
            },
        },
        confidence: Confidence::Confirmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::Duration;

    // Opts in to the relaxed address policy: these tests talk to loopback mock
    // servers and fixtures. The default policy is tested in `colonia_common`.
    fn token_for(domains: Vec<&str>) -> ScopeToken {
        let signing_key = generate_dev_keypair();
        let issued_at = Timestamp::now();
        let expires_at = issued_at + Duration::hours(1);
        ScopeToken::sign_new(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            &signing_key,
        )
        .with_address_policy(colonia_common::net_policy::AddressPolicy::AllowPrivate)
    }

    fn reasons_of(candidates: &[Candidate]) -> Vec<String> {
        candidates
            .iter()
            .filter_map(|c| {
                c.finding_draft
                    .evidence
                    .extra
                    .get("reason")?
                    .as_str()
                    .map(str::to_string)
            })
            .collect()
    }

    fn modern_valid_observation(now: Timestamp) -> TlsHandshakeObservation {
        TlsHandshakeObservation {
            negotiated_version: ObservedTlsVersion::Tls13,
            not_after: now + Duration::days(365),
            chain_validated: true,
            self_signed: false,
            issuer: "CN=modern.example.com".into(),
            subject: "CN=modern.example.com".into(),
            leaf_der: Vec::new(),
        }
    }

    fn obs(
        version: ObservedTlsVersion,
        not_after: Timestamp,
        chain_validated: bool,
        self_signed: bool,
    ) -> TlsHandshakeObservation {
        let dn = if self_signed {
            "CN=self".to_string()
        } else {
            "CN=subject".to_string()
        };
        TlsHandshakeObservation {
            negotiated_version: version,
            not_after,
            chain_validated,
            self_signed,
            issuer: if self_signed {
                dn.clone()
            } else {
                "CN=issuer".into()
            },
            subject: dn,
            leaf_der: Vec::new(),
        }
    }

    #[test]
    fn expired_certificate_case_flags_cert_expired() {
        let now = Timestamp::now();
        let observation = obs(
            ObservedTlsVersion::Tls12,
            now - Duration::days(1),
            true,
            false,
        );

        let candidates = evaluate_tls_health("expired.example.com", &observation, now);
        let reasons = reasons_of(&candidates);
        assert_eq!(
            reasons,
            vec![REASON_CERT_EXPIRED.to_string()],
            "expired leaf must produce the specific cert_expired finding, got {reasons:?}"
        );
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::WeakTlsConfiguration
        );
        assert!(!reasons.iter().any(|r| r == REASON_CERT_EXPIRES_SOON));
        // Raw facts are always present alongside the derived reason.
        assert!(
            candidates[0]
                .finding_draft
                .evidence
                .extra
                .get("issuer")
                .is_some()
        );
        assert!(
            candidates[0]
                .finding_draft
                .evidence
                .extra
                .get("not_after")
                .is_some()
        );
    }

    #[test]
    fn valid_modern_tls_case_produces_zero_findings() {
        let now = Timestamp::now();
        let obs = modern_valid_observation(now);
        let candidates = evaluate_tls_health("modern.example.com", &obs, now);
        assert!(
            candidates.is_empty(),
            "valid modern TLS must produce zero findings, got {:?}",
            reasons_of(&candidates)
        );
    }

    #[test]
    fn tls_1_0_still_enabled_case_flags_deprecated_protocol() {
        let now = Timestamp::now();
        let observation = obs(
            ObservedTlsVersion::Tls10,
            now + Duration::days(365),
            true,
            false,
        );

        let candidates = evaluate_tls_health("legacy.example.com", &observation, now);
        let reasons = reasons_of(&candidates);
        assert_eq!(
            reasons,
            vec![REASON_TLS_DEPRECATED_PROTOCOL.to_string()],
            "negotiated TLS 1.0 must flag tls_deprecated_protocol specifically, got {reasons:?}"
        );
        assert_eq!(
            candidates[0]
                .finding_draft
                .evidence
                .extra
                .get("negotiated_version")
                .and_then(|v| v.as_str()),
            Some("TLS1.0")
        );
    }

    #[test]
    fn tls_1_1_is_also_flagged_as_deprecated() {
        let now = Timestamp::now();
        let observation = obs(
            ObservedTlsVersion::Tls11,
            now + Duration::days(365),
            true,
            false,
        );
        let reasons = reasons_of(&evaluate_tls_health(
            "legacy11.example.com",
            &observation,
            now,
        ));
        assert_eq!(reasons, vec![REASON_TLS_DEPRECATED_PROTOCOL.to_string()]);
    }

    #[test]
    fn cert_expiring_within_30_days_is_flagged() {
        // Prompt 2.5 / Val B: expiry-window detection is unit-tested against
        // a constructed observation — never against the live self-signed
        // fixture (that leaf is long-lived so wall-clock drift cannot flake).
        let now = Timestamp::now();
        let observation = obs(
            ObservedTlsVersion::Tls13,
            now + Duration::days(10),
            true,
            false,
        );
        let reasons = reasons_of(&evaluate_tls_health("soon.example.com", &observation, now));
        assert_eq!(reasons, vec![REASON_CERT_EXPIRES_SOON.to_string()]);
    }

    #[test]
    fn cert_not_yet_in_warn_window_is_not_flagged_expires_soon() {
        let now = Timestamp::now();
        // Far beyond EXPIRY_WARN_WITHIN_DAYS — mirrors the long-lived live fixture.
        let observation = obs(
            ObservedTlsVersion::Tls13,
            now + Duration::days(3650),
            true,
            false,
        );
        let reasons = reasons_of(&evaluate_tls_health("far.example.com", &observation, now));
        assert!(
            reasons.is_empty(),
            "leaf outside the 30-day warn window must not flag expires-soon, got {reasons:?}"
        );
    }

    #[test]
    fn self_signed_leaf_is_flagged() {
        let now = Timestamp::now();
        let observation = obs(
            ObservedTlsVersion::Tls13,
            now + Duration::days(365),
            false,
            true,
        );
        let reasons = reasons_of(&evaluate_tls_health(
            "selfsigned.example.com",
            &observation,
            now,
        ));
        assert_eq!(reasons, vec![REASON_CERT_SELF_SIGNED.to_string()]);
        assert!(!reasons.iter().any(|r| r == REASON_CERT_CHAIN_INVALID));
    }

    #[tokio::test]
    async fn out_of_scope_host_is_rejected_before_handshake() {
        let token = token_for(vec!["in-scope.example.com"]);
        let err = check_tls_health("out-of-scope.example.com", &token)
            .await
            .expect_err("out-of-scope host must fail assert_in_scope");
        let _ = err;
    }

    #[test]
    fn split_host_port_defaults_to_443() {
        assert_eq!(split_host_port("example.com"), ("example.com", 443));
        assert_eq!(split_host_port("example.com:8443"), ("example.com", 8443));
    }

    // ---- live fixture (localhost:8543 self-signed) --------------------------

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_selfsigned_https_flags_self_signed_via_live_handshake() {
        let host = "localhost:8543";
        let token = token_for(vec![host]);

        let candidates = check_tls_health(host, &token)
            .await
            .expect("live TLS handshake against self-signed fixture must succeed");
        let reasons = reasons_of(&candidates);

        assert!(
            reasons.iter().any(|r| r == REASON_CERT_SELF_SIGNED),
            "live fixture must flag cert_self_signed after real tls_info/DER parse, got {reasons:?}"
        );
        // Long-lived leaf: live fixture must NOT carry time-sensitive expiry
        // reasons. Expires-soon / expired are unit-tested on constructed
        // observations (see cert_expiring_within_30_days_is_flagged).
        assert!(
            !reasons.iter().any(|r| r == REASON_CERT_EXPIRES_SOON),
            "live self-signed fixture must not depend on expires-soon (wall-clock), got {reasons:?}"
        );
        assert!(
            !reasons.iter().any(|r| r == REASON_CERT_EXPIRED),
            "live self-signed fixture must not be expired, got {reasons:?}"
        );
        assert!(!reasons.iter().any(|r| r == REASON_TLS_DEPRECATED_PROTOCOL));
        assert!(
            candidates
                .iter()
                .all(|c| c.finding_draft.vuln_class == VulnClass::WeakTlsConfiguration)
        );

        let self_signed = candidates
            .iter()
            .find(|c| {
                c.finding_draft
                    .evidence
                    .extra
                    .get("reason")
                    .and_then(|v| v.as_str())
                    == Some(REASON_CERT_SELF_SIGNED)
            })
            .expect("self-signed candidate");
        let extra = &self_signed.finding_draft.evidence.extra;
        assert!(
            extra
                .get("leaf_pem")
                .and_then(|v| v.as_str())
                .is_some_and(|pem| pem.contains("-----BEGIN CERTIFICATE-----")),
            "finding extra must carry independently-verifiable leaf PEM, got {extra}"
        );
        assert!(extra.get("issuer").and_then(|v| v.as_str()).is_some());
        assert!(extra.get("subject").and_then(|v| v.as_str()).is_some());
        assert!(extra.get("not_after").and_then(|v| v.as_str()).is_some());
        assert!(
            extra
                .get("negotiated_version")
                .and_then(|v| v.as_str())
                .is_some()
        );
        // issuer == subject on the live leaf (self-signed classification).
        assert_eq!(
            extra.get("issuer").and_then(|v| v.as_str()),
            extra.get("subject").and_then(|v| v.as_str()),
            "live fixture leaf must be self-signed (issuer==subject), got {extra}"
        );
    }
}
