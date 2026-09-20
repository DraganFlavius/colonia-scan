//! DNS hygiene checks (Milestone 2 Mechanism 3): SPF and DMARC TXT records.
//!
//! There is no live Docker DNS fixture for this mechanism — [`DnsResolve`] /
//! [`FakeDnsResolve`] is the intentional test seam (see Prompt 2.1 and
//! `colonia-common`'s recon contract).
//!
//! # Explicit gap: zone transfer (AXFR)
//! This module does **not** attempt DNS zone transfer (AXFR / IXFR). Most
//! resolver crates (including the Hickory client Colonia uses for ordinary
//! lookups) do not expose a clean AXFR API, and modern authoritative servers
//! refuse AXFR from the public internet by default. Probing for open zone
//! transfer is a deliberate future-milestone item, not a silent omission
//! from this checker.

use chrono::Utc;
use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::recon_contract::DnsResolve;
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::validator_contract::{Candidate, Confidence};
use uuid::Uuid;

/// Reason strings carried in finding evidence for DNS-hygiene candidates.
pub const REASON_MISSING_SPF: &str = "missing_spf";
pub const REASON_MISSING_DMARC: &str = "missing_dmarc";
/// DMARC is published but `p=none` (monitor-only, not enforcing).
pub const REASON_DMARC_POLICY_NONE: &str = "dmarc_policy_none";

/// `assert_in_scope` first, then TXT lookups for SPF on `domain` and DMARC
/// on `_dmarc.{domain}`. Flags missing SPF, missing DMARC, and a present
/// DMARC record whose organizational policy is `p=none`.
pub async fn check_dns_hygiene(
    domain: &str,
    resolver: &dyn DnsResolve,
    token: &ScopeToken,
) -> anyhow::Result<Vec<Candidate>> {
    assert_in_scope(token, domain)?;

    let domain = normalize_dns_name(domain);
    let mut out = Vec::new();

    let spf_txts = resolver.resolve_txt(&domain).await?;
    if find_spf_record(&spf_txts).is_none() {
        out.push(dns_candidate(
            &domain,
            Severity::Medium,
            REASON_MISSING_SPF,
            serde_json::json!({
                "check": "spf",
                "reason": REASON_MISSING_SPF,
                "queried_name": domain,
                "txt_records": spf_txts,
            }),
            None,
        ));
    }

    let dmarc_name = format!("_dmarc.{domain}");
    let dmarc_txts = resolver.resolve_txt(&dmarc_name).await?;
    match find_dmarc_record(&dmarc_txts) {
        None => {
            out.push(dns_candidate(
                &domain,
                Severity::Medium,
                REASON_MISSING_DMARC,
                serde_json::json!({
                    "check": "dmarc",
                    "reason": REASON_MISSING_DMARC,
                    "queried_name": dmarc_name,
                    "txt_records": dmarc_txts,
                }),
                None,
            ));
        }
        Some(record) => {
            if dmarc_organizational_policy(record).is_some_and(|p| p.eq_ignore_ascii_case("none")) {
                out.push(dns_candidate(
                    &domain,
                    Severity::Medium,
                    REASON_DMARC_POLICY_NONE,
                    serde_json::json!({
                        "check": "dmarc",
                        "reason": REASON_DMARC_POLICY_NONE,
                        "queried_name": dmarc_name,
                        "dmarc_record": record,
                        "policy": "none",
                    }),
                    Some(record),
                ));
            }
        }
    }

    Ok(out)
}

fn normalize_dns_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn find_spf_record(txts: &[String]) -> Option<&str> {
    txts.iter().map(String::as_str).find(|t| is_spf_record(t))
}

fn find_dmarc_record(txts: &[String]) -> Option<&str> {
    txts.iter().map(String::as_str).find(|t| is_dmarc_record(t))
}

/// SPF version token is exactly six characters (`v=spf1`), then end-of-string
/// or whitespace (RFC 7208).
fn is_spf_record(txt: &str) -> bool {
    let txt = txt.trim();
    let Some(prefix) = txt.get(..6) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("v=spf1") {
        return false;
    }
    txt.len() == 6 || txt.as_bytes().get(6).is_some_and(u8::is_ascii_whitespace)
}

/// DMARC version token is eight characters (`v=DMARC1`), then typically `;`.
fn is_dmarc_record(txt: &str) -> bool {
    let txt = txt.trim();
    let Some(prefix) = txt.get(..8) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("v=dmarc1") {
        return false;
    }
    txt.len() == 8
        || txt
            .as_bytes()
            .get(8)
            .is_some_and(|b| *b == b';' || b.is_ascii_whitespace())
}

/// Returns the DMARC organizational policy tag value (`p=...`), not
/// `sp=` / `pct=` / other tags that also start with `p`.
fn dmarc_organizational_policy(record: &str) -> Option<&str> {
    for part in record.split(';') {
        let part = part.trim();
        let Some((tag, value)) = part.split_once('=') else {
            continue;
        };
        if tag.trim().eq_ignore_ascii_case("p") {
            return Some(value.trim());
        }
    }
    None
}

fn dns_candidate(
    domain: &str,
    severity: Severity,
    reason: &str,
    extra: serde_json::Value,
    raw_response: Option<&str>,
) -> Candidate {
    Candidate {
        finding_draft: Finding {
            id: Uuid::new_v4(),
            target: domain.to_string(),
            vuln_class: VulnClass::WeakDnsHygiene,
            severity,
            discovered_at: Utc::now(),
            evidence: Evidence {
                raw_request: Some(format!("TXT lookup for DNS hygiene ({reason})")),
                raw_response: raw_response.map(str::to_string),
                extra,
            },
        },
        confidence: Confidence::Confirmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use colonia_common::recon_contract::FakeDnsResolve;
    use colonia_common::scope::generate_dev_keypair;

    fn token_for(domains: Vec<&str>) -> ScopeToken {
        let signing_key = generate_dev_keypair();
        let issued_at = Utc::now();
        let expires_at = issued_at + Duration::hours(1);
        ScopeToken::sign_new(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            &signing_key,
        )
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

    #[tokio::test]
    async fn healthy_spf_and_dmarc_reject_produces_zero_findings() {
        let domain = "healthy.example.com";
        let resolver = FakeDnsResolve::new()
            .with_txt(domain, vec!["v=spf1 include:_spf.google.com -all".into()])
            .with_txt(
                format!("_dmarc.{domain}"),
                vec!["v=DMARC1; p=reject; rua=mailto:dmarc@example.com".into()],
            );
        let token = token_for(vec![domain]);

        let candidates = check_dns_hygiene(domain, &resolver, &token)
            .await
            .expect("hygiene check must succeed");
        assert!(
            candidates.is_empty(),
            "expected no findings, got {:?}",
            reasons_of(&candidates)
        );
    }

    #[tokio::test]
    async fn missing_spf_is_flagged() {
        let domain = "no-spf.example.com";
        let resolver = FakeDnsResolve::new().with_txt(
            format!("_dmarc.{domain}"),
            vec!["v=DMARC1; p=reject;".into()],
        );
        let token = token_for(vec![domain]);

        let candidates = check_dns_hygiene(domain, &resolver, &token)
            .await
            .expect("hygiene check must succeed");
        let reasons = reasons_of(&candidates);
        assert!(
            reasons.iter().any(|r| r == REASON_MISSING_SPF),
            "expected missing_spf, got {reasons:?}"
        );
        assert!(!reasons.iter().any(|r| r == REASON_MISSING_DMARC));
        assert_eq!(
            candidates
                .iter()
                .find(|c| {
                    c.finding_draft
                        .evidence
                        .extra
                        .get("reason")
                        .and_then(|v| v.as_str())
                        == Some(REASON_MISSING_SPF)
                })
                .map(|c| c.finding_draft.vuln_class),
            Some(VulnClass::WeakDnsHygiene)
        );
    }

    #[tokio::test]
    async fn dmarc_p_none_is_flagged_with_specific_weak_policy_reason() {
        let domain = "monitor-only.example.com";
        let resolver = FakeDnsResolve::new()
            .with_txt(domain, vec!["v=spf1 -all".into()])
            .with_txt(
                format!("_dmarc.{domain}"),
                vec!["v=DMARC1; p=none; rua=mailto:dmarc@example.com".into()],
            );
        let token = token_for(vec![domain]);

        let candidates = check_dns_hygiene(domain, &resolver, &token)
            .await
            .expect("hygiene check must succeed");
        let reasons = reasons_of(&candidates);
        assert_eq!(
            reasons,
            vec![REASON_DMARC_POLICY_NONE.to_string()],
            "p=none must use the specific weak-policy reason, not a generic/missing one"
        );
        assert!(!reasons.iter().any(|r| r == REASON_MISSING_DMARC));
        assert!(!reasons.iter().any(|r| r == "weak_dmarc"));
        assert!(!reasons.iter().any(|r| r == "dmarc_weak"));

        let hit = &candidates[0];
        assert_eq!(hit.finding_draft.vuln_class, VulnClass::WeakDnsHygiene);
        assert_eq!(
            hit.finding_draft
                .evidence
                .extra
                .get("policy")
                .and_then(|v| v.as_str()),
            Some("none")
        );
        assert_eq!(
            hit.finding_draft
                .evidence
                .extra
                .get("reason")
                .and_then(|v| v.as_str()),
            Some(REASON_DMARC_POLICY_NONE)
        );
    }

    #[tokio::test]
    async fn missing_dmarc_is_flagged() {
        let domain = "no-dmarc.example.com";
        let resolver = FakeDnsResolve::new().with_txt(domain, vec!["v=spf1 mx -all".into()]);
        let token = token_for(vec![domain]);

        let candidates = check_dns_hygiene(domain, &resolver, &token)
            .await
            .expect("hygiene check must succeed");
        let reasons = reasons_of(&candidates);
        assert!(reasons.iter().any(|r| r == REASON_MISSING_DMARC));
        assert!(!reasons.iter().any(|r| r == REASON_DMARC_POLICY_NONE));
        assert!(
            !reasons.iter().any(|r| r == REASON_MISSING_SPF),
            "SPF was published; must not also flag missing_spf, got {reasons:?}"
        );
    }

    #[tokio::test]
    async fn pct_and_sp_tags_are_not_mistaken_for_organizational_p() {
        // `pct=100` and `sp=none` must not be parsed as `p=...`.
        let domain = "tags.example.com";
        let resolver = FakeDnsResolve::new()
            .with_txt(domain, vec!["v=spf1 -all".into()])
            .with_txt(
                format!("_dmarc.{domain}"),
                vec!["v=DMARC1; p=reject; sp=none; pct=100;".into()],
            );
        let token = token_for(vec![domain]);

        let candidates = check_dns_hygiene(domain, &resolver, &token)
            .await
            .expect("hygiene check must succeed");
        assert!(
            candidates.is_empty(),
            "sp=/pct= must not trigger p=none, got {:?}",
            reasons_of(&candidates)
        );
    }

    #[tokio::test]
    async fn out_of_scope_domain_is_rejected_before_any_lookup() {
        let resolver = FakeDnsResolve::new();
        let token = token_for(vec!["in-scope.example.com"]);

        let err = check_dns_hygiene("out-of-scope.example.com", &resolver, &token)
            .await
            .expect_err("out-of-scope domain must fail assert_in_scope");
        let _ = err;
    }
}
