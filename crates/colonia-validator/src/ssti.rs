//! Server-side template injection detector (Milestone 3).
//!
//! # SAFETY-CRITICAL CONSTRAINT
//! Every marker sent by this module is a **safe arithmetic expression only**
//! (`{{7*7}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>`, and similarly bounded forms).
//! This module proves template evaluation exists. It **never** attempts
//! object/attribute access, sandbox escape, or code-execution payloads —
//! including ones "known to be common in write-ups." Identical in spirit to
//! Milestone 2's read-only rule for unauthenticated-service probes.
//!
//! # Discipline
//! Echoing the raw marker unevaluated is the **safe** case (matches
//! `ssti-safe-host`) and must **not** be flagged. Flag only when the
//! arithmetic evaluates to `49` **at the injection point**, confirmed by
//! unique canary tokens wrapping the expression (`{left}49{right}`). A page
//! that merely contains the digits `49` elsewhere (e.g. "49 items found")
//! is never enough.
//!
//! # Probe surface
//! Same shared param list as XSS
//! ([`crate::injection_params::COMMON_INJECTION_PARAM_NAMES`]). Paths are a
//! small fixed list including `/greet` (the local SSTI fixture route) plus
//! `/` and `/search` for parity with the XSS surface — not every recon URL.

use chrono::Utc;
use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::validator_contract::{Candidate, Confidence};
use reqwest::Client;
use uuid::Uuid;

use crate::injection_params::COMMON_INJECTION_PARAM_NAMES;

/// Paths probed for SSTI (fixed, explicit — not a crawler).
const SSTI_PATHS: &[&str] = &["/", "/search", "/greet"];

/// Expected decimal result of every safe arithmetic marker (`7*7`).
const EVALUATED_RESULT: &str = "49";

/// SAFETY-CRITICAL allow-list. Only these expression forms may be sent.
/// Do not append object-access / RCE payloads here — ever.
const SAFE_ARITHMETIC_EXPRESSIONS: &[&str] = &["{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>"];

/// Emptied by accident → compile failure, not a delayed test failure.
const _: () = assert!(!SAFE_ARITHMETIC_EXPRESSIONS.is_empty());
const _: () = assert!(!SSTI_PATHS.is_empty());

/// Shared injection-point names for this mechanism (same list as XSS).
#[inline]
pub(crate) fn injection_param_names() -> &'static [&'static str] {
    COMMON_INJECTION_PARAM_NAMES
}

/// Build `{left}{expression}{right}` for a single safe arithmetic syntax.
pub fn wrap_arithmetic_marker(expression: &str, left: &str, right: &str) -> String {
    format!("{left}{expression}{right}")
}

/// Evidence that arithmetic evaluated **at the injection point**: the unique
/// canary sandwich `{left}49{right}` appears in the body. Bare `49` elsewhere
/// does not match. The unevaluated wrapped marker does not match either.
pub fn evaluated_at_injection_point(body: &str, left: &str, right: &str) -> bool {
    let evaluated = format!("{left}{EVALUATED_RESULT}{right}");
    body.contains(&evaluated)
}

/// True when the body still contains the unevaluated wrapped marker (safe echo).
pub fn unevaluated_marker_echoed(body: &str, wrapped_marker: &str) -> bool {
    body.contains(wrapped_marker)
}

fn fresh_canaries() -> (String, String) {
    // Unique per `check_ssti` invocation (two fresh UUIDs) — not fixed
    // literals reused across scans. Hex-only after the prefix: no `{`, `$`,
    // `#`, `<`, `%` that template engines might treat as syntax. The same
    // pair is reused for every path×param×expression within one call so the
    // evaluated sandwich stays consistent; UUID entropy makes incidental
    // page collisions on `{left}49{right}` vanishingly unlikely.
    let left = format!("cL{}", Uuid::new_v4().as_simple());
    let right = format!("cR{}", Uuid::new_v4().as_simple());
    (left, right)
}

/// Probe common injection params with **safe arithmetic markers only**.
/// Flags only when `{canary_l}49{canary_r}` appears (evaluated at the sink).
pub async fn check_ssti(
    host: &str,
    http: &Client,
    token: &ScopeToken,
) -> anyhow::Result<Vec<Candidate>> {
    assert_in_scope(token, host)?;

    let (canary_l, canary_r) = fresh_canaries();
    let mut out = Vec::new();

    for path in SSTI_PATHS {
        for param in injection_param_names() {
            for expression in SAFE_ARITHMETIC_EXPRESSIONS {
                let wrapped = wrap_arithmetic_marker(expression, &canary_l, &canary_r);
                let url = format!(
                    "http://{host}{path}?{param}={}",
                    percent_encode_query_component(&wrapped)
                );

                let response = match http.get(&url).send().await {
                    Ok(response) => response,
                    Err(err) => {
                        tracing::warn!(
                            host,
                            path,
                            param,
                            expression,
                            error = %err,
                            "ssti probe GET failed; skipping this injection point"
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
                            expression,
                            error = %err,
                            "ssti body read failed; skipping this injection point"
                        );
                        continue;
                    }
                };

                if !evaluated_at_injection_point(&body, &canary_l, &canary_r) {
                    continue;
                }

                out.push(Candidate {
                    finding_draft: Finding {
                        id: Uuid::new_v4(),
                        target: host.to_string(),
                        vuln_class: VulnClass::ServerSideTemplateInjection,
                        severity: Severity::High,
                        discovered_at: Utc::now(),
                        evidence: Evidence {
                            raw_request: Some(format!("GET {request_url}")),
                            raw_response: Some(truncate_for_evidence(&body)),
                            extra: serde_json::json!({
                                "path": path,
                                "parameter": param,
                                "expression": expression,
                                "wrapped_marker": wrapped,
                                "canary_left": canary_l,
                                "canary_right": canary_r,
                                "evaluated_result": EVALUATED_RESULT,
                                "reason": "safe arithmetic marker evaluated at injection point (canary sandwich)",
                                "safety": "arithmetic-only; no object-access or RCE payloads are ever sent",
                            }),
                        },
                    },
                    confidence: Confidence::Confirmed,
                });
                // One confirmed evaluation on this host is enough.
                return Ok(out);
            }
        }
    }

    Ok(out)
}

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
            "ssti must not fork its own param-name list"
        );
        assert_eq!(
            injection_param_names(),
            crate::reflected_xss::injection_param_names(),
            "ssti and reflected_xss must share one param-name list"
        );
    }

    /// Fragments that must never appear in [`SAFE_ARITHMETIC_EXPRESSIONS`].
    const FORBIDDEN: &[&str] = &[
        "__",
        ".",
        "`",
        "[",
        "]",
        "class",
        "mro",
        "globals",
        "builtins",
        "import",
        "config",
        "self",
        "request",
        "os",
        "popen",
        "system",
        "eval",
        "exec",
        "lipsum",
        "cycler",
        "joiner",
        "namespace",
        "subprocess",
        "open(",
        "file(",
        "read(",
        "write(",
        "\\x",
        "{{_",
        "${_",
        "#{_",
    ];

    const _: () = assert!(!FORBIDDEN.is_empty());

    #[test]
    fn safe_arithmetic_allow_list_rejects_exploit_like_markers() {
        // The four known-good forms must remain present.
        for required in ["{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>"] {
            assert!(
                SAFE_ARITHMETIC_EXPRESSIONS.contains(&required),
                "allow-list must include required safe form {required}"
            );
        }

        // Every entry — including any future fifth syntax — is scanned for
        // genuinely dangerous fragments. Asserting only the four literals
        // would miss an unsafe addition to this array.

        // Conservative character class: only what the four arithmetic forms need.
        // A fifth marker that introduces letters (config/os/…) or quotes fails here.
        fn chars_are_arithmetic_only(expr: &str) -> bool {
            expr.chars().all(|c| {
                matches!(
                    c,
                    '{' | '}' | '$' | '#' | '<' | '%' | '=' | '>' | '7' | '*' | ' '
                )
            })
        }

        // Non-emptiness of SAFE_ARITHMETIC_EXPRESSIONS is enforced at compile
        // time (`const _: () = assert!(...)` above), not re-checked at runtime.
        for expr in SAFE_ARITHMETIC_EXPRESSIONS {
            assert!(
                expr.contains("7*7"),
                "every allow-listed marker must be 7*7 arithmetic, got {expr}"
            );
            assert!(
                chars_are_arithmetic_only(expr),
                "SAFETY: marker {expr:?} contains characters outside the arithmetic-only class"
            );
            let lowered = expr.to_ascii_lowercase();
            for forbidden in FORBIDDEN {
                assert!(
                    !lowered.contains(forbidden),
                    "SAFETY: allow-list entry {expr:?} must not contain exploit-like fragment {forbidden:?}"
                );
            }
        }
    }

    #[test]
    fn canaries_are_uuid_derived_not_fixed_literals() {
        let (a_l, a_r) = fresh_canaries();
        let (b_l, b_r) = fresh_canaries();
        assert!(a_l.starts_with("cL") && a_r.starts_with("cR"));
        assert_ne!(
            a_l, b_l,
            "left canaries must differ across fresh_canaries calls"
        );
        assert_ne!(
            a_r, b_r,
            "right canaries must differ across fresh_canaries calls"
        );
        assert_ne!(a_l, a_r, "left and right within one pair must differ");
        // Hex-only after the prefix — no template metacharacters.
        for token in [&a_l[2..], &a_r[2..], &b_l[2..], &b_r[2..]] {
            assert!(
                token.chars().all(|c| c.is_ascii_hexdigit()),
                "canary entropy must be hex-only, got {token}"
            );
        }
    }

    #[test]
    fn evaluated_result_requires_canary_sandwich_not_bare_49() {
        let left = "cLdeadbeef";
        let right = "cRcafe";
        let wrapped = wrap_arithmetic_marker("{{7*7}}", left, right);
        assert_eq!(wrapped, "cLdeadbeef{{7*7}}cRcafe");

        assert!(evaluated_at_injection_point(
            &format!("<p>Hello {left}49{right}</p>"),
            left,
            right
        ));
        assert!(
            !evaluated_at_injection_point("<p>49 items found</p>", left, right),
            "bare '49 items found' must not confirm SSTI"
        );
        assert!(
            !evaluated_at_injection_point(&format!("<p>Hello {wrapped}</p>"), left, right),
            "unevaluated marker echo must not confirm SSTI"
        );
        assert!(unevaluated_marker_echoed(
            &format!("<p>Hello {wrapped}</p>"),
            &wrapped
        ));
    }

    #[tokio::test]
    async fn out_of_scope_host_is_rejected_before_any_request() {
        let token = token_for(vec!["allowed.colonia.test"]);
        let http = Client::new();
        let err = check_ssti("evil.example", &http, &token)
            .await
            .expect_err("out-of-scope host must fail before HTTP");
        let msg = format!("{err:#}").to_lowercase();
        assert!(
            msg.contains("scope") || msg.contains("not authorized"),
            "expected a scope error, got: {msg}"
        );
    }

    #[tokio::test]
    async fn wiremock_evaluated_jinja_is_flagged_literal_echo_is_not() {
        #[derive(Debug)]
        struct GreentName {
            evaluate_jinja_arith: bool,
        }

        impl wiremock::Respond for GreentName {
            fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
                let name = request
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "name")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let rendered = if self.evaluate_jinja_arith {
                    // Only the safe Jinja arithmetic form — mirrors textbook SSTI.
                    name.replace("{{7*7}}", "49")
                } else {
                    name
                };
                let body =
                    format!("<!DOCTYPE html><html><body><p>Hello {rendered}</p></body></html>");
                ResponseTemplate::new(200).set_body_string(body)
            }
        }

        let vuln = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/greet"))
            .respond_with(GreentName {
                evaluate_jinja_arith: true,
            })
            .mount(&vuln)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("no sink"))
            .mount(&vuln)
            .await;

        let host = vuln.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let candidates = check_ssti(&host, &http, &token)
            .await
            .expect("evaluating mock must succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::ServerSideTemplateInjection
        );
        assert_eq!(candidates[0].confidence, Confidence::Confirmed);

        let safe = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/greet"))
            .respond_with(GreentName {
                evaluate_jinja_arith: false,
            })
            .mount(&safe)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<html><body><p>49 items found (decoy)</p></body></html>"),
            )
            .mount(&safe)
            .await;

        let host_safe = safe.address().to_string();
        let token_safe = token_for(vec![host_safe.as_str()]);
        let candidates_safe = check_ssti(&host_safe, &http, &token_safe)
            .await
            .expect("literal-echo mock must succeed");
        assert!(
            candidates_safe.is_empty(),
            "literal marker echo + decoy '49 items' must not flag, got {candidates_safe:?}"
        );
    }

    #[tokio::test]
    async fn wiremock_decoy_bare_49_items_found_is_not_flagged() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<html><body><p>Search returned 49 items found</p>\
                 <p>No template evaluation here.</p></body></html>",
            ))
            .mount(&server)
            .await;

        let host = server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let candidates = check_ssti(&host, &http, &token)
            .await
            .expect("decoy mock must succeed");
        assert!(
            candidates.is_empty(),
            "unrelated '49 items found' must not flag SSTI, got {candidates:?}"
        );
    }

    // ---- real fixture stack (8088 vulnerable / 8089 safe) --------------

    #[tokio::test]
    async fn fixture_ssti_vulnerable_host_is_flagged() {
        if !fixture_tests_enabled() {
            return;
        }
        let host = "localhost:8088";
        let token = token_for(vec![host]);
        let http = Client::new();

        let candidates = check_ssti(host, &http, &token)
            .await
            .expect("ssti-vulnerable-host probe must succeed");
        assert_eq!(
            candidates.len(),
            1,
            "vulnerable host must produce one ServerSideTemplateInjection, got: {candidates:?}"
        );
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::ServerSideTemplateInjection
        );
        assert_eq!(candidates[0].confidence, Confidence::Confirmed);
        let left = candidates[0]
            .finding_draft
            .evidence
            .extra
            .get("canary_left")
            .and_then(|v| v.as_str())
            .expect("canary_left");
        let right = candidates[0]
            .finding_draft
            .evidence
            .extra
            .get("canary_right")
            .and_then(|v| v.as_str())
            .expect("canary_right");
        let body = candidates[0]
            .finding_draft
            .evidence
            .raw_response
            .as_deref()
            .unwrap_or("");
        assert!(
            evaluated_at_injection_point(body, left, right),
            "evidence body must contain the canary-wrapped evaluated result"
        );
    }

    #[tokio::test]
    async fn fixture_ssti_safe_host_produces_zero_findings() {
        if !fixture_tests_enabled() {
            return;
        }
        let host = "localhost:8089";
        let token = token_for(vec![host]);
        let http = Client::new();

        let candidates = check_ssti(host, &http, &token)
            .await
            .expect("ssti-safe-host probe must succeed");
        assert!(
            candidates.is_empty(),
            "safe host echoes markers literally and must produce zero findings, got: {candidates:?}"
        );
    }
}
