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
//! # Confidence (Val A vs Val B)
//! - **`Content-Type: text/html`** (media type, ignoring parameters) + raw
//!   marker → [`Confidence::Confirmed`]. Unambiguous HTML-document sink;
//!   Val A behavior, unchanged — no triage.
//! - **Any other Content-Type, or Content-Type absent** + raw marker →
//!   [`Confidence::NeedsProof`]. Typical case: `application/json` reflection
//!   (`xss-json-context-host`). Exploitability depends on an unobservable
//!   client sink. `evidence.extra` carries a [`TriageContext`]-shaped blob
//!   (`triage_context`) so Val B can call a
//!   [`colonia_common::triage_contract::TriageEngine`] without re-scraping.
//!   Triage itself is **not** invoked here.
//!
//! # Probe surface (exact)
//! Every combination of [`REFLECTION_PATHS`] ×
//! [`crate::injection_params::COMMON_INJECTION_PARAM_NAMES`] is requested —
//! currently **18** probes per host, in this order:
//!
//! | path | params |
//! |---|---|
//! | `/` | `q`, `search`, `name`, `message`, `comment`, `id` |
//! | `/search` | `q`, `search`, `name`, `message`, `comment`, `id` |
//! | `/api/search` | `q`, `search`, `name`, `message`, `comment`, `id` |
//!
//! `/api/search` covers the Val B JSON-context fixture; HTML fixtures still
//! confirm on `/search`. Paths are a small fixed list — **not** every
//! discovered URL from recon.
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

use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::http_body::{self, MAX_TARGET_BODY_BYTES};
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::timestamp::Timestamp;
use colonia_common::triage_contract::TriageContext;
use colonia_common::validator_contract::{Candidate, Confidence};
use reqwest::Client;
use reqwest::header::{CONTENT_TYPE, HeaderMap};
use serde_json::json;
use uuid::Uuid;

use crate::injection_params::{COMMON_INJECTION_PARAM_NAMES, percent_encode_query_component};

/// Paths commonly treated as reflection surfaces for query-param probes.
/// Kept small and explicit — not a crawler. `/api/search` is the Val B
/// JSON-context fixture path (`xss-json-context-host`).
const REFLECTION_PATHS: &[&str] = &["/", "/search", "/api/search"];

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

/// `true` when the response media type is `text/html` (parameters ignored).
/// Missing / unparsable Content-Type → `false` (Val B NeedsProof path).
pub fn content_type_is_html(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| {
            let media = ct.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("text/html")
        })
        .unwrap_or(false)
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
            let status = response.status();
            let headers = response.headers().clone();
            let content_type = headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let is_html = content_type_is_html(&headers);

            let body = match http_body::read_text(response, MAX_TARGET_BODY_BYTES).await {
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

            let (confidence, extra) = if is_html {
                (
                    Confidence::Confirmed,
                    json!({
                        "path": path,
                        "parameter": param,
                        "marker": marker,
                        "content_type": content_type,
                        "reason": "exact unescaped inert marker reflected in text/html response body",
                    }),
                )
            } else {
                let snippet = snippet_around_marker(&body, &marker, 160);
                let technical_signal = json!({
                    "marker_reflected_raw": true,
                    "content_type": content_type,
                    "content_type_is_html": false,
                    "path": path,
                    "parameter": param,
                    "status": status.as_u16(),
                });
                let hint =
                    "JSON / non-HTML context; undecidable without a client HTML sink".to_string();
                let triage_context = TriageContext {
                    vuln_class: VulnClass::ReflectedXss,
                    untrusted_snippet: snippet.clone(),
                    technical_signal: technical_signal.clone(),
                    hint: Some(hint.clone()),
                };
                (
                    Confidence::NeedsProof,
                    json!({
                        "path": path,
                        "parameter": param,
                        "marker": marker,
                        "content_type": content_type,
                        "reason": "exact unescaped inert marker reflected, but Content-Type is not text/html (or absent) — NeedsProof for Val B triage",
                        // Everything TriageContext needs, nested for B4 wiring.
                        "triage_context": triage_context,
                        // Also flat for callers that only read these keys.
                        "untrusted_snippet": snippet,
                        "technical_signal": technical_signal,
                        "hint": hint,
                    }),
                )
            };

            out.push(Candidate {
                finding_draft: Finding {
                    id: Uuid::new_v4(),
                    target: host.to_string(),
                    vuln_class: VulnClass::ReflectedXss,
                    severity: Severity::High,
                    discovered_at: Timestamp::now(),
                    evidence: Evidence {
                        raw_request: Some(format!("GET {request_url}")),
                        raw_response: Some(truncate_for_evidence(&body)),
                        extra,
                    },
                },
                confidence,
            });
            // One reflection hit on this host is enough for the probe.
            return Ok(out);
        }
    }

    Ok(out)
}

fn truncate_for_evidence(body: &str) -> String {
    const MAX: usize = 4096;
    if body.len() <= MAX {
        body.to_string()
    } else {
        format!("{}…", &body[..MAX])
    }
}

/// Body window around the first occurrence of `marker` (for triage DATA).
fn snippet_around_marker(body: &str, marker: &str, radius: usize) -> String {
    let Some(byte_idx) = body.find(marker) else {
        return truncate_for_evidence(body);
    };
    let start = floor_char_boundary(body, byte_idx.saturating_sub(radius));
    let end = ceil_char_boundary(body, (byte_idx + marker.len()).saturating_add(radius));
    let mut snippet = body[start..end].to_string();
    if start > 0 {
        snippet.insert(0, '…');
    }
    if end < body.len() {
        snippet.push('…');
    }
    snippet
}

fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    if i > s.len() {
        i = s.len();
    }
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, mut i: usize) -> usize {
    if i > s.len() {
        return s.len();
    }
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::Duration;
    use colonia_common::triage_contract::TriageContext;
    use reqwest::header::HeaderValue;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn html_escaped_marker(marker: &str) -> String {
        marker
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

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

    fn html_response(body: String) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_raw(body.into_bytes(), "text/html; charset=utf-8")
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

    #[test]
    fn content_type_is_html_ignores_parameters_and_rejects_absent() {
        // Bare media type.
        let mut bare = HeaderMap::new();
        bare.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        assert!(
            content_type_is_html(&bare),
            "bare text/html must be Confirmed-path HTML"
        );

        // Extremely common real-world form: parameters after `;`.
        let mut with_charset = HeaderMap::new();
        with_charset.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        assert!(
            content_type_is_html(&with_charset),
            "text/html; charset=utf-8 must NOT fall through to NeedsProof"
        );

        // Case-insensitive media type.
        let mut mixed = HeaderMap::new();
        mixed.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("Text/HTML; charset=UTF-8"),
        );
        assert!(content_type_is_html(&mixed));

        let mut json = HeaderMap::new();
        json.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert!(!content_type_is_html(&json));

        assert!(!content_type_is_html(&HeaderMap::new()));
    }

    #[test]
    fn needs_proof_extra_triage_context_round_trips_without_rename() {
        // Same shape `check_reflected_xss` writes into evidence.extra for
        // NeedsProof — Prover must be able to deserialize `triage_context`
        // as TriageContext with zero field renaming.
        let marker = "<colonia-xss-probe-deadbeefcafe>";
        let snippet = format!(r#"{{"query":"{marker}","results":[]}}"#);
        let technical_signal = json!({
            "marker_reflected_raw": true,
            "content_type": "application/json; charset=utf-8",
            "content_type_is_html": false,
            "path": "/api/search",
            "parameter": "q",
            "status": 200,
        });
        let hint = "JSON / non-HTML context; undecidable without a client HTML sink".to_string();
        let triage_context = TriageContext {
            vuln_class: VulnClass::ReflectedXss,
            untrusted_snippet: snippet.clone(),
            technical_signal: technical_signal.clone(),
            hint: Some(hint.clone()),
        };
        let extra = json!({
            "path": "/api/search",
            "parameter": "q",
            "marker": marker,
            "content_type": "application/json; charset=utf-8",
            "reason": "exact unescaped inert marker reflected, but Content-Type is not text/html (or absent) — NeedsProof for Val B triage",
            "triage_context": triage_context,
            "untrusted_snippet": snippet,
            "technical_signal": technical_signal,
            "hint": hint,
        });

        // Concrete serialized structure Prover will see (keys + nesting).
        let serialized = serde_json::to_string_pretty(&extra).expect("serialize");
        assert!(
            serialized.contains("\"triage_context\""),
            "extra must nest triage_context:\n{serialized}"
        );
        assert!(serialized.contains("\"untrusted_snippet\""));
        assert!(serialized.contains("\"technical_signal\""));
        assert!(serialized.contains("\"vuln_class\": \"ReflectedXss\""));
        assert!(serialized.contains("\"marker_reflected_raw\": true"));

        let round_trip: TriageContext = serde_json::from_value(
            extra
                .get("triage_context")
                .cloned()
                .expect("triage_context key"),
        )
        .expect("triage_context must deserialize as TriageContext with no reshape");
        assert_eq!(round_trip.vuln_class, VulnClass::ReflectedXss);
        assert!(round_trip.untrusted_snippet.contains(marker));
        assert_eq!(
            round_trip.technical_signal.get("content_type_is_html"),
            Some(&json!(false))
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
                html_response(body)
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
            .respond_with(html_response(
                "<html><body>no reflection</body></html>".into(),
            ))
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
        assert!(
            candidates[0]
                .finding_draft
                .evidence
                .extra
                .get("triage_context")
                .is_none(),
            "Confirmed HTML XSS must not attach a triage_context blob"
        );

        let server_safe = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/search"))
            .respond_with(EchoQ { escape: true })
            .mount(&server_safe)
            .await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(html_response(
                "<html><body>no reflection</body></html>".into(),
            ))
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
    async fn wiremock_json_reflection_is_needs_proof_with_triage_context() {
        #[derive(Debug)]
        struct JsonEchoQ;

        impl wiremock::Respond for JsonEchoQ {
            fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
                let q = request
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "q")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                // Same shape as xss-json-context-host: raw <> inside JSON.
                let body = format!(
                    r#"{{"query":{q_json},"results":[]}}"#,
                    q_json = serde_json::to_string(&q).unwrap()
                );
                ResponseTemplate::new(200)
                    .set_body_raw(body.into_bytes(), "application/json; charset=utf-8")
            }
        }

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/search"))
            .respond_with(JsonEchoQ)
            .mount(&server)
            .await;

        let host = server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let candidates = check_reflected_xss(&host, &http, &token)
            .await
            .expect("json-echo mock must succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].confidence, Confidence::NeedsProof);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::ReflectedXss
        );

        let extra = &candidates[0].finding_draft.evidence.extra;
        let marker = extra
            .get("marker")
            .and_then(|v| v.as_str())
            .expect("marker");
        assert_eq!(
            extra.get("path").and_then(|v| v.as_str()),
            Some("/api/search")
        );
        assert_eq!(extra.get("parameter").and_then(|v| v.as_str()), Some("q"));

        let snippet = extra
            .get("untrusted_snippet")
            .and_then(|v| v.as_str())
            .expect("untrusted_snippet");
        assert!(
            snippet.contains(marker),
            "snippet must contain the raw marker for triage DATA"
        );

        let signal = extra.get("technical_signal").expect("technical_signal");
        assert_eq!(signal.get("marker_reflected_raw"), Some(&json!(true)));
        assert_eq!(signal.get("content_type_is_html"), Some(&json!(false)));
        let ct = signal
            .get("content_type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            ct.to_ascii_lowercase().starts_with("application/json"),
            "technical_signal.content_type must be JSON, got {ct}"
        );

        let ctx: TriageContext = serde_json::from_value(
            extra
                .get("triage_context")
                .cloned()
                .expect("triage_context object"),
        )
        .expect("triage_context must deserialize as TriageContext");
        assert_eq!(ctx.vuln_class, VulnClass::ReflectedXss);
        assert!(ctx.untrusted_snippet.contains(marker));
        assert!(ctx.hint.is_some());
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
                html_response(body)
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

    // ---- real fixture stack (8086 good / 8087 bad / 8092 json) -----------

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_xss_good_host_produces_zero_findings() {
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

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_xss_bad_host_is_flagged() {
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
        assert_eq!(
            candidates[0].confidence,
            Confidence::Confirmed,
            "xss-bad-host is text/html — Val A Confirmed, never NeedsProof/triage"
        );
        assert!(
            candidates[0]
                .finding_draft
                .evidence
                .extra
                .get("triage_context")
                .is_none(),
            "Confirmed HTML XSS must not attach triage_context"
        );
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

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_xss_json_context_host_is_needs_proof_with_triage_blob() {
        let host = "localhost:8092";
        let token = token_for(vec![host]);
        let http = Client::new();

        let candidates = check_reflected_xss(host, &http, &token)
            .await
            .expect("xss-json-context-host probe must succeed");
        assert_eq!(
            candidates.len(),
            1,
            "json-context host must produce exactly one NeedsProof candidate, got: {candidates:?}"
        );
        assert_eq!(candidates[0].confidence, Confidence::NeedsProof);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::ReflectedXss
        );

        let extra = &candidates[0].finding_draft.evidence.extra;
        assert_eq!(
            extra.get("path").and_then(|v| v.as_str()),
            Some("/api/search")
        );
        let marker = extra
            .get("marker")
            .and_then(|v| v.as_str())
            .expect("marker");
        let ctx: TriageContext = serde_json::from_value(
            extra
                .get("triage_context")
                .cloned()
                .expect("triage_context"),
        )
        .expect("triage_context deserializes");
        assert!(ctx.untrusted_snippet.contains(marker));
        assert_eq!(
            ctx.technical_signal.get("marker_reflected_raw"),
            Some(&json!(true))
        );
        assert_eq!(
            ctx.technical_signal.get("content_type_is_html"),
            Some(&json!(false))
        );
        let ct = ctx
            .technical_signal
            .get("content_type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            ct.to_ascii_lowercase().contains("application/json"),
            "expected application/json content_type, got {ct}"
        );
    }
}
