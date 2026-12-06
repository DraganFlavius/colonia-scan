//! SQL injection **candidate** discovery (Milestone 3) — deliberately thin.
//!
//! # What this is *not*
//! This module does **not** decide whether a parameter is injectable. It
//! does not send SQL metacharacters, boolean payloads, UNION probes, or any
//! other injection heuristic. sqlmap (Prover, behind
//! `assert_active_exploitation_authorized`) is the authority on
//! injectability. A Validator-side guess would either duplicate that
//! expertise badly or create false confidence.
//!
//! # What this *is*
//! Structural existence only: is there a live, parameter-consuming endpoint
//! here at all? Every match is [`Confidence::NeedsProof`] with
//! `vuln_class: SqlInjection` and `evidence.extra` carrying exactly
//! `target_url` and `parameter` — nothing more.
//!
//! # Probe surface
//! Same shared param list as XSS/SSTI
//! ([`crate::injection_params::COMMON_INJECTION_PARAM_NAMES`]). Paths are a
//! small fixed list including `/product` and `/product-safe` (the local
//! SQLi fixture routes from Prompt C1) plus `/` and `/search` for parity
//! with the other Milestone 3 surfaces — not a crawler.

use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::http_body::{self, MAX_TARGET_BODY_BYTES};
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::timestamp::Timestamp;
use colonia_common::validator_contract::{Candidate, Confidence};
use reqwest::Client;
use serde_json::json;
use uuid::Uuid;

use crate::injection_params::{COMMON_INJECTION_PARAM_NAMES, percent_encode_query_component};

/// Paths probed for live parameter-consuming endpoints (fixed — not a crawler).
const SQLI_CANDIDATE_PATHS: &[&str] = &["/", "/search", "/product", "/product-safe"];

/// Two innocuous values used only to detect *parameter consumption*
/// (response differs). Never injection payloads.
const INNOCUOUS_A: &str = "1";
const INNOCUOUS_B: &str = "2";

const _: () = assert!(!SQLI_CANDIDATE_PATHS.is_empty());

/// Shared injection-point names (same list as XSS / SSTI — do not fork).
#[inline]
pub(crate) fn injection_param_names() -> &'static [&'static str] {
    COMMON_INJECTION_PARAM_NAMES
}

/// Discover live, parameter-consuming endpoints as SQLi **candidates**.
///
/// Does not attempt to determine injectability. Both the vulnerable and
/// safe `/product` fixture routes must produce [`Confidence::NeedsProof`]
/// candidates when they consume `id` — safety is Prover/sqlmap's job.
pub async fn check_sql_injection_candidates(
    host: &str,
    http: &Client,
    token: &ScopeToken,
) -> anyhow::Result<Vec<Candidate>> {
    assert_in_scope(token, host)?;

    let mut out = Vec::new();

    for path in SQLI_CANDIDATE_PATHS {
        for param in injection_param_names() {
            let url_a = format!(
                "http://{host}{path}?{param}={}",
                percent_encode_query_component(INNOCUOUS_A)
            );
            let url_b = format!(
                "http://{host}{path}?{param}={}",
                percent_encode_query_component(INNOCUOUS_B)
            );

            let (status_a, body_a) = match fetch_status_body(http, &url_a).await {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::warn!(
                        host,
                        path,
                        param,
                        error = %err,
                        "sqli-candidate probe GET (A) failed; skipping"
                    );
                    continue;
                }
            };

            // Structural gate: live 200, not 404 (or other non-success).
            if status_a != 200 {
                continue;
            }

            let (status_b, body_b) = match fetch_status_body(http, &url_b).await {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::warn!(
                        host,
                        path,
                        param,
                        error = %err,
                        "sqli-candidate probe GET (B) failed; skipping"
                    );
                    continue;
                }
            };
            if status_b != 200 {
                continue;
            }

            // Cheap, honest consumption signal: response differs between two
            // innocuous values. No injection payload is ever sent.
            if body_a == body_b {
                continue;
            }

            let target_url = url_a;
            out.push(Candidate {
                finding_draft: Finding {
                    id: Uuid::new_v4(),
                    target: host.to_string(),
                    vuln_class: VulnClass::SqlInjection,
                    severity: Severity::High,
                    discovered_at: Timestamp::now(),
                    evidence: Evidence {
                        raw_request: Some(format!("GET {target_url}")),
                        raw_response: None,
                        extra: json!({
                            "target_url": target_url,
                            "parameter": param,
                        }),
                    },
                },
                confidence: Confidence::NeedsProof,
            });
        }
    }

    Ok(out)
}

async fn fetch_status_body(http: &Client, url: &str) -> anyhow::Result<(u16, String)> {
    let response = http.get(url).send().await?;
    let status = response.status().as_u16();
    let body = http_body::read_text(response, MAX_TARGET_BODY_BYTES)
        .await
        .unwrap_or_default();
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::scope::{ScopeToken, generate_dev_keypair};
    use colonia_common::timestamp::{Duration, Timestamp};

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

    #[test]
    fn uses_the_shared_injection_param_list_including_id() {
        assert!(injection_param_names().contains(&"id"));
        assert_eq!(
            injection_param_names(),
            COMMON_INJECTION_PARAM_NAMES,
            "must expose the shared COMMON_INJECTION_PARAM_NAMES list, not a fork"
        );
    }

    #[tokio::test]
    async fn out_of_scope_is_rejected_before_http() {
        let token = token_for(vec!["example.com"]);
        let http = Client::new();
        let err = check_sql_injection_candidates("not-example.com", &http, &token)
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("not covered") || msg.contains("OutOfScope") || msg.contains("scope"),
            "unexpected error: {msg}"
        );
    }

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_product_and_product_safe_both_yield_needsproof_id_candidates() {
        // Both routes are live, parameter-consuming endpoints. The SAFE one
        // is intentionally still NeedsProof here — injectability is Prover/
        // sqlmap's job, not a Validator heuristic.
        let host = "localhost:8088";
        let token = token_for(vec!["localhost", "localhost:8088"]);
        let http = Client::new();
        let candidates = check_sql_injection_candidates(host, &http, &token)
            .await
            .expect("sqli candidate check");

        let id_hits: Vec<_> = candidates
            .iter()
            .filter(|c| {
                c.finding_draft.vuln_class == VulnClass::SqlInjection
                    && c.confidence == Confidence::NeedsProof
                    && c.finding_draft
                        .evidence
                        .extra
                        .get("parameter")
                        .and_then(|v| v.as_str())
                        == Some("id")
            })
            .collect();

        let urls: Vec<&str> = id_hits
            .iter()
            .filter_map(|c| {
                c.finding_draft
                    .evidence
                    .extra
                    .get("target_url")
                    .and_then(|v| v.as_str())
            })
            .collect();

        assert!(
            urls.iter()
                .any(|u| u.contains("/product?") && u.contains("id=")),
            "expected NeedsProof candidate for /product?id=: {urls:?}"
        );
        assert!(
            urls.iter()
                .any(|u| u.contains("/product-safe?") && u.contains("id=")),
            "expected NeedsProof candidate for /product-safe?id= (still NeedsProof on purpose): {urls:?}"
        );

        for c in &id_hits {
            let extra = &c.finding_draft.evidence.extra;
            let obj = extra.as_object().expect("extra object");
            assert_eq!(
                obj.len(),
                2,
                "evidence.extra must carry exactly two keys, got {obj:?}"
            );
            assert!(
                obj.contains_key("target_url"),
                "missing target_url: {obj:?}"
            );
            assert!(obj.contains_key("parameter"), "missing parameter: {obj:?}");
        }
    }
}
