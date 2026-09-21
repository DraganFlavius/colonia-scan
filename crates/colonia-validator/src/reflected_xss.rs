//! Reflected XSS detector (Milestone 3).
//!
//! # Discipline
//! A reflected substring alone is not a finding. This checker sends a unique,
//! **inert** marker (`<colonia-xss-probe-{random}>` — invented tag name a
//! browser would ignore) into common query params and flags **only** when the
//! **exact** literal marker — including raw `<` and `>` — appears in the
//! response body. If the server HTML-escapes the marker to
//! `&lt;colonia-xss-probe-…&gt;`, that is correct safe behavior and must
//! **not** be flagged. A naive `body.contains("colonia-xss-probe")` would
//! wrongly ignore escaping; this module never does that.
//!
//! # Probe surface (exact)
//! Every combination of [`REFLECTION_PATHS`] ×
//! [`crate::injection_params::COMMON_INJECTION_PARAM_NAMES`] is requested —
//! currently **10** probes per host, in this order:
//!
//! | path | params |
//! |---|---|
//! | `/` | `q`, `search`, `name`, `message`, `comment` |
//! | `/search` | `q`, `search`, `name`, `message`, `comment` |
//!
//! All five param names from the Milestone 3 contract are tried on both
//! paths. The local `xss-*-host` fixtures only reflect `q` on `/search`;
//! the other nine combinations are still sent and simply do not confirm on
//! that fixture. Paths are a small fixed list — **not** every discovered
//! URL from recon.
//!
//! # Known limitation (deliberate, this wave)
//! This first marker only tests whether raw `<` / `>` survive unescaped in
//! the response body (typical HTML text / element context). A sink that
//! escapes `<`/`>` but leaves `"` or `'` unescaped inside an HTML
//! **attribute** context (e.g. `value="{input}"`) can still be exploitable
//! XSS that this marker would miss entirely. That is an accepted scope
//! limit of this first XSS mechanism — not an oversight. An
//! attribute-context marker variant is **not** planned in this PR; it would
//! be a separate, explicit follow-up if/when that coverage is required.
//!
//! Injection-point param names come from
//! [`crate::injection_params::COMMON_INJECTION_PARAM_NAMES`] — shared with
//! [`crate::ssti`], not duplicated here.

use chrono::Utc;
use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::validator_contract::{Candidate, Confidence};
use reqwest::Client;
use uuid::Uuid;

use crate::injection_params::COMMON_INJECTION_PARAM_NAMES;

/// Paths commonly treated as reflection surfaces for query-param probes.
/// Kept small and explicit — not a crawler.
const REFLECTION_PATHS: &[&str] = &["/", "/search"];

/// Emptied by accident → compile failure, not a delayed test failure.
const _: () = assert!(!REFLECTION_PATHS.is_empty());

/// Shared injection-point names for this mechanism (same list as SSTI).
#[inline]
pub(crate) fn injection_param_names() -> &'static [&'static str] {
    COMMON_INJECTION_PARAM_NAMES
}

/// Build a unique inert XSS probe marker: `<colonia-xss-probe-{id}>`.
///
/// The tag name is invented and meaningless; even if reflected raw, a browser
/// treats it as an unknown element. This is never a real exploit payload.
pub fn inert_xss_marker() -> String {
    let id = Uuid::new_v4().as_simple().to_string();
    format!("<colonia-xss-probe-{id}>")
}

/// True only when `marker` appears **literally** in `body`, including raw
/// `<` / `>` bytes. HTML-entity-escaped forms (`&lt;…&gt;`) do **not** match.
pub fn unescaped_marker_reflected(body: &str, marker: &str) -> bool {
    debug_assert!(
        marker.starts_with('<') && marker.ends_with('>'),
        "XSS probe markers must be angle-bracketed tags"
    );
    body.contains(marker)
}

/// Probe common reflection query params on a small path list. Flags only when
/// the exact unescaped inert marker is reflected in the response body.
pub async fn check_reflected_xss(
    host: &str,
    http: &Client,
    token: &ScopeToken,
) -> anyhow::Result<Vec<Candidate>> {
    assert_in_scope(token, host)?;

    let marker = inert_xss_marker();
    let mut out = Vec::new();

    for path in REFLECTION_PATHS {
        for param in injection_param_names() {
            let url = format!(
                "http://{host}{path}?{param}={}",
                percent_encode_query_component(&marker)
            );
            let response = match http.get(&url).send().await {
                Ok(response) => response,
                Err(err) => {
                    tracing::warn!(
                        host,
                        path,
                        param,
                        error = %err,
                        "reflected-xss probe GET failed; skipping this injection point"
                    );
                    continue;
                }
            };

            let request_url = response.url().clone();
            let body = match response.text().await {
                Ok(body) => body,
                Err(err) => {
                    tracing::warn!(
                        host,
                        path,
                        param,
                        error = %err,
                        "reflected-xss body read failed; skipping this injection point"
                    );
                    continue;
                }
            };

            if !unescaped_marker_reflected(&body, &marker) {
                continue;
            }

            out.push(Candidate {
                finding_draft: Finding {
                    id: Uuid::new_v4(),
                    target: host.to_string(),
                    vuln_class: VulnClass::ReflectedXss,
                    severity: Severity::High,
                    discovered_at: Utc::now(),
                    evidence: Evidence {
                        raw_request: Some(format!("GET {request_url}")),
                        raw_response: Some(truncate_for_evidence(&body)),
                        extra: serde_json::json!({
                            "path": path,
                            "parameter": param,
                            "marker": marker,
                            "reason": "exact unescaped inert marker reflected in response body",
                        }),
                    },
                },
                confidence: Confidence::Confirmed,
            });
            // One confirmed reflection on this host is enough for the probe.
            return Ok(out);
        }
    }

    Ok(out)
}

/// Percent-encode a query component so `<` / `>` survive the request URI
/// and arrive as the intended marker value at the server.
fn percent_encode_query_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 3);
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn truncate_for_evidence(body: &str) -> String {
    const MAX: usize = 4096;
    if body.len() <= MAX {
        body.to_string()
    } else {
        format!("{}…", &body[..MAX])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use colonia_common::scope::generate_dev_keypair;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn html_escaped_marker(marker: &str) -> String {
        marker
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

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

    fn fixture_tests_enabled() -> bool {
        if std::env::var("COLONIA_VALIDATOR_FIXTURE_TESTS").is_err() {
            eprintln!(
                "skipping: set COLONIA_VALIDATOR_FIXTURE_TESTS=1 with the fixture stack running \
                 (docker compose -f fixtures/docker-compose.yml up -d) to run this test"
            );
            return false;
        }
        true
    }

    #[test]
    fn uses_the_shared_injection_param_list() {
        assert_eq!(
            injection_param_names(),
            COMMON_INJECTION_PARAM_NAMES,
            "reflected_xss must not fork its own param-name list"
        );
        assert!(
            COMMON_INJECTION_PARAM_NAMES.contains(&"q")
                && COMMON_INJECTION_PARAM_NAMES.contains(&"search")
                && COMMON_INJECTION_PARAM_NAMES.contains(&"name")
                && COMMON_INJECTION_PARAM_NAMES.contains(&"message")
                && COMMON_INJECTION_PARAM_NAMES.contains(&"comment"),
            "shared list must cover the documented common injection points"
        );
    }

    #[test]
    fn inert_marker_shape_is_angle_bracketed_invented_tag() {
        let marker = inert_xss_marker();
        assert!(
            marker.starts_with("<colonia-xss-probe-") && marker.ends_with('>'),
            "marker must be <colonia-xss-probe-{{id}}>, got {marker}"
        );
        assert!(
            !marker.contains('&'),
            "marker itself must be the raw tag, not a pre-escaped string"
        );
    }

    #[test]
    fn exact_unescaped_marker_is_required_escaped_is_safe() {
        let marker = "<colonia-xss-probe-deadbeefcafe>";
        let escaped = html_escaped_marker(marker);
        assert_eq!(escaped, "&lt;colonia-xss-probe-deadbeefcafe&gt;");

        assert!(unescaped_marker_reflected(
            &format!("<p>Results for: {marker}</p>"),
            marker
        ));
        assert!(!unescaped_marker_reflected(
            &format!("<p>Results for: {escaped}</p>"),
            marker
        ));
        // Substring without angle brackets must never count.
        assert!(!unescaped_marker_reflected(
            "<p>docs mention colonia-xss-probe in prose</p>",
            marker
        ));
    }

    #[test]
    fn decoy_escaped_word_elsewhere_is_not_a_signal() {
        let marker = "<colonia-xss-probe-uniqueid001>";
        // Page already contains the decoy word / escaped tag text, but our
        // probe marker is only present in escaped form — must not flag.
        let body = format!(
            "<html><body>\
             <p>Help text mentions colonia-xss-probe in docs.</p>\
             <p>Static sample: &lt;colonia-xss-probe-static&gt;</p>\
             <p>Echo: {}</p>\
             </body></html>",
            html_escaped_marker(marker)
        );
        assert!(
            !unescaped_marker_reflected(&body, marker),
            "escaped reflection + decoy prose must not confirm XSS"
        );
    }

    #[tokio::test]
    async fn out_of_scope_host_is_rejected_before_any_request() {
        let token = token_for(vec!["allowed.colonia.test"]);
        let http = Client::new();
        let err = check_reflected_xss("evil.example", &http, &token)
            .await
            .expect_err("out-of-scope host must fail before HTTP");
        let msg = format!("{err:#}");
        assert!(
            msg.to_lowercase().contains("scope") || msg.to_lowercase().contains("not authorized"),
            "expected a scope error, got: {msg}"
        );
    }

    #[tokio::test]
    async fn wiremock_raw_reflection_is_flagged_escaped_is_not() {
        #[derive(Debug)]
        struct EchoQ {
            escape: bool,
        }

        impl wiremock::Respond for EchoQ {
            fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
                let q = request
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "q")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let rendered = if self.escape {
                    html_escaped_marker(&q)
                } else {
                    q
                };
                let body = format!("<html><body><p>Results for: {rendered}</p></body></html>");
                ResponseTemplate::new(200).set_body_string(body)
            }
        }

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search"))
            .respond_with(EchoQ { escape: false })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<html><body>no reflection</body></html>"),
            )
            .mount(&server)
            .await;

        let host = server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let candidates = check_reflected_xss(&host, &http, &token)
            .await
            .expect("raw-echo mock must succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::ReflectedXss
        );
        assert_eq!(candidates[0].confidence, Confidence::Confirmed);
        assert_eq!(candidates[0].finding_draft.severity, Severity::High);

        let server_safe = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search"))
            .respond_with(EchoQ { escape: true })
            .mount(&server_safe)
            .await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<html><body>no reflection</body></html>"),
            )
            .mount(&server_safe)
            .await;

        let host_safe = server_safe.address().to_string();
        let token_safe = token_for(vec![host_safe.as_str()]);
        let candidates_safe = check_reflected_xss(&host_safe, &http, &token_safe)
            .await
            .expect("escaped-echo mock must succeed");
        assert!(
            candidates_safe.is_empty(),
            "HTML-escaped reflection must not be flagged, got {candidates_safe:?}"
        );
    }

    #[tokio::test]
    async fn wiremock_decoy_escaped_colonia_xss_probe_word_is_not_flagged() {
        let server = MockServer::start().await;

        #[derive(Debug)]
        struct DecoyEscapeEcho;

        impl wiremock::Respond for DecoyEscapeEcho {
            fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
                let q = request
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "q" || k == "search" || k == "name")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                // Decoy prose + escaped probe — never the raw marker.
                let body = format!(
                    "<html><body>\
                     <p>Documentation mentions colonia-xss-probe for operators.</p>\
                     <p>Sample: &lt;colonia-xss-probe-example&gt;</p>\
                     <p>Echo: {}</p>\
                     </body></html>",
                    html_escaped_marker(&q)
                );
                ResponseTemplate::new(200).set_body_string(body)
            }
        }

        Mock::given(method("GET"))
            .respond_with(DecoyEscapeEcho)
            .mount(&server)
            .await;

        let host = server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let candidates = check_reflected_xss(&host, &http, &token)
            .await
            .expect("decoy mock must succeed");
        assert!(
            candidates.is_empty(),
            "decoy 'colonia-xss-probe' prose / escaped tags must not flag, got {candidates:?}"
        );
    }

    // ---- real fixture stack (8086 good / 8087 bad) ----------------------

    #[tokio::test]
    async fn fixture_xss_good_host_produces_zero_findings() {
        if !fixture_tests_enabled() {
            return;
        }
        let host = "localhost:8086";
        let token = token_for(vec![host]);
        let http = Client::new();

        let candidates = check_reflected_xss(host, &http, &token)
            .await
            .expect("xss-good-host probe must succeed");
        assert!(
            candidates.is_empty(),
            "xss-good-host HTML-escapes the marker and must produce zero findings, got: {candidates:?}"
        );
    }

    #[tokio::test]
    async fn fixture_xss_bad_host_is_flagged() {
        if !fixture_tests_enabled() {
            return;
        }
        let host = "localhost:8087";
        let token = token_for(vec![host]);
        let http = Client::new();

        let candidates = check_reflected_xss(host, &http, &token)
            .await
            .expect("xss-bad-host probe must succeed");
        assert_eq!(
            candidates.len(),
            1,
            "xss-bad-host must produce exactly one ReflectedXss finding, got: {candidates:?}"
        );
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::ReflectedXss
        );
        assert_eq!(candidates[0].confidence, Confidence::Confirmed);
        let marker = candidates[0]
            .finding_draft
            .evidence
            .extra
            .get("marker")
            .and_then(|v| v.as_str())
            .expect("evidence.extra.marker");
        let body = candidates[0]
            .finding_draft
            .evidence
            .raw_response
            .as_deref()
            .unwrap_or("");
        assert!(
            unescaped_marker_reflected(body, marker),
            "signed evidence body must contain the exact unescaped marker"
        );
        assert!(
            !body.contains(&html_escaped_marker(marker)) || body.contains(marker),
            "bad host must reflect raw brackets, not only entities"
        );
    }
}
