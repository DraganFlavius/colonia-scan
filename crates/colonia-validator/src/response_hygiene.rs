//! Response-hygiene checks (Milestone 2 Mechanism 1).
//!
//! # Discipline
//! Missing security headers and weak cookie flags are findings based on
//! **absence** observed on a real response — one scoped GET, then every
//! header/cookie check runs against that same [`reqwest::Response`]. CORS
//! and open-redirect findings require a second, deliberate probe that
//! **observes** reflected/`Location` behavior; they are never inferred from
//! config alone.
//!
//! # Cookie "session-like" heuristic
//! A `Set-Cookie` name is treated as session-like (and therefore required to
//! carry `Secure`, `HttpOnly`, and a `SameSite` attribute) when the name,
//! compared case-insensitively, contains any of these substrings:
//! `session`, `sess`, `auth`, `token`, `jwt`, `sid`, `sso`, `login`,
//! `remember`. Plain preference cookies (e.g. `theme=dark`) are ignored.
//! This is a judgment call: false negatives on exotic session names are
//! preferred over flooding findings on every analytics cookie.

use anyhow::Context;
use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::timestamp::Timestamp;
use colonia_common::validator_contract::{Candidate, Confidence};
use reqwest::header::{CONTENT_SECURITY_POLICY, HeaderMap, SET_COOKIE, STRICT_TRANSPORT_SECURITY};
use reqwest::{Client, Response};
use uuid::Uuid;

/// Deliberately non-routable Origin used only for the CORS reflection probe.
pub const CORS_PROBE_ORIGIN: &str = "https://colonia-cors-probe.invalid";

/// Distinctive external URL embedded in open-redirect parameter probes.
pub const OPEN_REDIRECT_PROBE_URL: &str = "https://colonia-open-redirect-probe.invalid/landed";

/// Query parameter names commonly abused for open redirects.
const OPEN_REDIRECT_PARAM_NAMES: &[&str] = &["redirect", "url", "next", "return_to", "continue"];

/// Substrings that mark a cookie name as session-like (see module docs).
const SESSION_LIKE_NAME_MARKERS: &[&str] = &[
    "session", "sess", "auth", "token", "jwt", "sid", "sso", "login", "remember",
];

/// Emptied by accident → compile failure, not a delayed test failure.
const _: () = assert!(!OPEN_REDIRECT_PARAM_NAMES.is_empty());
const _: () = assert!(!SESSION_LIKE_NAME_MARKERS.is_empty());

/// One scoped GET to `http://{host}/`, then [`check_security_headers`] and
/// [`check_cookie_flags`] against **that same response** — no per-check
/// refetch. CORS and open-redirect are separate probes ([`check_cors`],
/// [`check_open_redirect`]).
pub async fn check_response_hygiene(
    host: &str,
    http: &Client,
    token: &ScopeToken,
) -> anyhow::Result<Vec<Candidate>> {
    assert_in_scope(token, host)?;

    let url = format!("http://{host}/");
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;

    let mut candidates = check_security_headers(&response);
    candidates.extend(check_cookie_flags(&response));
    Ok(candidates)
}

/// Flags missing CSP, HSTS (HTTPS only), `X-Content-Type-Options`, and
/// clickjacking exposure when neither `X-Frame-Options` nor CSP
/// `frame-ancestors` protects against framing.
pub fn check_security_headers(response: &Response) -> Vec<Candidate> {
    let target = response_target(response);
    let headers = response.headers();
    let https = response.url().scheme().eq_ignore_ascii_case("https");
    let mut out = Vec::new();

    let mut missing: Vec<&str> = Vec::new();
    if !header_present(headers, &CONTENT_SECURITY_POLICY) {
        missing.push("Content-Security-Policy");
    }
    if https && !header_present(headers, &STRICT_TRANSPORT_SECURITY) {
        missing.push("Strict-Transport-Security");
    }
    if !header_present(
        headers,
        &reqwest::header::HeaderName::from_static("x-content-type-options"),
    ) {
        missing.push("X-Content-Type-Options");
    }

    if !missing.is_empty() {
        out.push(candidate(
            &target,
            VulnClass::MissingSecurityHeaders,
            Severity::Medium,
            Evidence {
                raw_request: Some(format!("GET {}", response.url())),
                raw_response: Some(summarize_security_headers(headers, https)),
                extra: serde_json::json!({
                    "missing_headers": missing,
                    "scheme": response.url().scheme(),
                }),
            },
        ));
    }

    if !framing_is_denied(headers) {
        out.push(candidate(
            &target,
            VulnClass::ClickjackingExposure,
            Severity::Medium,
            Evidence {
                raw_request: Some(format!("GET {}", response.url())),
                raw_response: Some(summarize_framing_headers(headers)),
                extra: serde_json::json!({
                    "x_frame_options": header_value(headers, "x-frame-options"),
                    "content_security_policy": header_value(headers, "content-security-policy"),
                    "reason": "neither X-Frame-Options nor CSP frame-ancestors denies framing",
                }),
            },
        ));
    }

    out
}

/// Parses every `Set-Cookie` and flags session-like cookies missing
/// `Secure`, `HttpOnly`, or a `SameSite` attribute.
pub fn check_cookie_flags(response: &Response) -> Vec<Candidate> {
    let target = response_target(response);
    let mut out = Vec::new();

    for value in response.headers().get_all(SET_COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        let parsed = parse_set_cookie(raw);
        if !is_session_like(&parsed.name) {
            continue;
        }

        let mut missing_attrs: Vec<&str> = Vec::new();
        if !parsed.secure {
            missing_attrs.push("Secure");
        }
        if !parsed.http_only {
            missing_attrs.push("HttpOnly");
        }
        if !parsed.same_site {
            missing_attrs.push("SameSite");
        }
        if missing_attrs.is_empty() {
            continue;
        }

        out.push(candidate(
            &target,
            VulnClass::InsecureCookie,
            Severity::Medium,
            Evidence {
                raw_request: Some(format!("GET {}", response.url())),
                raw_response: Some(raw.to_string()),
                extra: serde_json::json!({
                    "cookie_name": parsed.name,
                    "missing_attributes": missing_attrs,
                    "session_like_heuristic": SESSION_LIKE_NAME_MARKERS,
                }),
            },
        ));
    }

    out
}

/// True when the pair is the dangerous CORS finding: ACAO reflects
/// [`CORS_PROBE_ORIGIN`] (case-insensitive) **and** ACAC is `true`.
///
/// A lone `Access-Control-Allow-Origin: *` without credentials is **not**
/// a match. This is the sole detection predicate used by [`check_cors`];
/// provers/tests that claim "signed bytes alone still detect" must call
/// this function — not a parallel string-contains approximation.
pub fn cors_reflected_origin_with_credentials(acao: Option<&str>, acac: Option<&str>) -> bool {
    let reflects_probe = acao.is_some_and(|v| v.eq_ignore_ascii_case(CORS_PROBE_ORIGIN));
    let credentials_true = acac.is_some_and(|v| v.eq_ignore_ascii_case("true"));

    // Wildcard without credentials: deliberately not flagged (see check_cors).
    if acao == Some("*") && !credentials_true {
        return false;
    }

    reflects_probe && credentials_true
}

/// Sends a GET with [`CORS_PROBE_ORIGIN`] and flags **only** the dangerous
/// combination: `Access-Control-Allow-Origin` reflecting that exact Origin
/// **and** `Access-Control-Allow-Credentials: true`.
///
/// A lone `Access-Control-Allow-Origin: *` without credentials is a much
/// weaker finding and is **not** flagged here. (If a future check ever
/// surfaces the wildcard-without-credentials case, it must use a distinctly
/// lower severity — `Low` — and a different code path; do not fold it into
/// [`VulnClass::CorsMisconfiguration`] as emitted today.)
pub async fn check_cors(
    host: &str,
    http: &Client,
    token: &ScopeToken,
) -> anyhow::Result<Vec<Candidate>> {
    assert_in_scope(token, host)?;

    let url = format!("http://{host}/cors");
    let response = http
        .get(&url)
        .header(reqwest::header::ORIGIN, CORS_PROBE_ORIGIN)
        .send()
        .await
        .with_context(|| format!("GET {url} (CORS probe) failed"))?;

    let headers = response.headers();
    let acao = header_value(headers, "access-control-allow-origin");
    let acac = header_value(headers, "access-control-allow-credentials");

    if !cors_reflected_origin_with_credentials(acao.as_deref(), acac.as_deref()) {
        return Ok(Vec::new());
    }

    Ok(vec![candidate(
        host,
        VulnClass::CorsMisconfiguration,
        Severity::High,
        Evidence {
            raw_request: Some(format!("GET {url}\nOrigin: {CORS_PROBE_ORIGIN}")),
            raw_response: Some(format!(
                "Access-Control-Allow-Origin: {}\nAccess-Control-Allow-Credentials: {}",
                acao.as_deref().unwrap_or(""),
                acac.as_deref().unwrap_or(""),
            )),
            extra: serde_json::json!({
                "probe_origin": CORS_PROBE_ORIGIN,
                "access_control_allow_origin": acao,
                "access_control_allow_credentials": acac,
                "finding_kind": "reflected_origin_with_credentials",
            }),
        },
    )])
}

/// Tries [`OPEN_REDIRECT_PARAM_NAMES`] with [`OPEN_REDIRECT_PROBE_URL`] and
/// flags only when `Location` equals that probe value **exactly** (byte-exact
/// string equality after trimming surrounding whitespace from the header
/// value). Never follows the redirect (`redirect::Policy::none()`).
///
/// Scope: [`assert_in_scope`] runs once at the top of this function, before
/// any probe request. Re-checking inside the parameter loop is unnecessary
/// — `ScopeToken` is immutable for the call, and every iteration targets the
/// same `host` already authorized. There is no path that issues these
/// requests without that check having succeeded first.
pub async fn check_open_redirect(
    host: &str,
    http: &Client,
    token: &ScopeToken,
) -> anyhow::Result<Vec<Candidate>> {
    assert_in_scope(token, host)?;

    // Redirect policy is a Client-level setting in reqwest; the caller's
    // client may follow redirects and would hide the intermediate Location.
    // Build a no-follow client for this probe only. TLS/HTTP settings still
    // come from defaults; scope was already checked above.
    let _ = http; // caller-supplied client is the scope/auth contract seam;
    // redirect following must be disabled independently.
    // The guarded constructor keeps this client under the same address policy
    // as every other scan client.
    let no_follow = colonia_common::guarded_net::guarded_client_builder(token.address_policy())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build no-follow HTTP client for open-redirect probe")?;

    let mut out = Vec::new();
    for param in OPEN_REDIRECT_PARAM_NAMES {
        let url = open_redirect_probe_url(host, param);
        let response = no_follow
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url} (open-redirect probe) failed"))?;

        let Some(location) = header_value(response.headers(), "location") else {
            continue;
        };
        if location != OPEN_REDIRECT_PROBE_URL {
            continue;
        }

        out.push(candidate(
            host,
            VulnClass::OpenRedirect,
            Severity::High,
            Evidence {
                raw_request: Some(format!("GET {url}")),
                raw_response: Some(format!("HTTP {} Location: {location}", response.status())),
                extra: serde_json::json!({
                    "parameter": param,
                    "probe_url": OPEN_REDIRECT_PROBE_URL,
                    "location": location,
                }),
            },
        ));
        // One confirmed open redirect on this host is enough for the probe.
        break;
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn candidate(
    target: &str,
    vuln_class: VulnClass,
    severity: Severity,
    evidence: Evidence,
) -> Candidate {
    Candidate {
        finding_draft: Finding {
            id: Uuid::new_v4(),
            target: target.to_string(),
            vuln_class,
            severity,
            discovered_at: Timestamp::now(),
            evidence,
        },
        confidence: Confidence::Confirmed,
    }
}

fn response_target(response: &Response) -> String {
    let url = response.url();
    match (url.host_str(), url.port_or_known_default()) {
        (Some(host), Some(port))
            if (url.scheme() == "http" && port != 80)
                || (url.scheme() == "https" && port != 443)
                || url.port().is_some() =>
        {
            format!("{host}:{port}")
        }
        (Some(host), _) => host.to_string(),
        _ => url.to_string(),
    }
}

fn header_present(headers: &HeaderMap, name: &reqwest::header::HeaderName) -> bool {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| !s.trim().is_empty())
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)?
        .to_str()
        .ok()
        .map(|s| s.trim().to_string())
}

/// Framing is denied if `X-Frame-Options` is `DENY`/`SAMEORIGIN`, or CSP
/// `frame-ancestors` lists sources **without** a bare `*` token.
///
/// Wildcard detection splits the directive value on whitespace and compares
/// each source token to the literal `*`. It is **not** a substring search
/// on the raw header (which would misfire on host wildcards like
/// `*.example.com`).
fn framing_is_denied(headers: &HeaderMap) -> bool {
    if let Some(xfo) = header_value(headers, "x-frame-options") {
        let xfo = xfo.to_ascii_lowercase();
        if xfo == "deny" || xfo == "sameorigin" {
            return true;
        }
    }
    if let Some(csp) = header_value(headers, "content-security-policy")
        && let Some(ancestors) = csp_directive_value(&csp, "frame-ancestors")
    {
        let tokens: Vec<&str> = ancestors.split_whitespace().collect();
        if tokens.is_empty() {
            return false;
        }
        // Bare `*` means any origin may frame. Host wildcards like
        // `*.example.com` are different tokens and still count as a
        // restriction (an allow-list), i.e. framing is denied for everyone
        // outside that list — including our probe perspective of "is there
        // *any* framing control present".
        if tokens.contains(&"*") {
            return false;
        }
        return true;
    }
    false
}

fn csp_directive_value(csp: &str, name: &str) -> Option<String> {
    for directive in csp.split(';') {
        let directive = directive.trim();
        let mut parts = directive.split_whitespace();
        let Some(dir_name) = parts.next() else {
            continue;
        };
        if dir_name.eq_ignore_ascii_case(name) {
            let rest: Vec<&str> = parts.collect();
            return Some(rest.join(" "));
        }
    }
    None
}

fn summarize_security_headers(headers: &HeaderMap, https: bool) -> String {
    format!(
        "CSP={:?}; HSTS={:?} (checked={https}); X-Content-Type-Options={:?}",
        header_value(headers, "content-security-policy"),
        header_value(headers, "strict-transport-security"),
        header_value(headers, "x-content-type-options"),
    )
}

fn summarize_framing_headers(headers: &HeaderMap) -> String {
    format!(
        "X-Frame-Options={:?}; CSP={:?}",
        header_value(headers, "x-frame-options"),
        header_value(headers, "content-security-policy"),
    )
}

#[derive(Debug)]
struct ParsedSetCookie {
    name: String,
    secure: bool,
    http_only: bool,
    same_site: bool,
}

fn parse_set_cookie(raw: &str) -> ParsedSetCookie {
    let mut parts = raw.split(';');
    let name_value = parts.next().unwrap_or("").trim();
    let name = name_value
        .split_once('=')
        .map(|(n, _)| n.trim().to_string())
        .unwrap_or_else(|| name_value.to_string());

    let mut secure = false;
    let mut http_only = false;
    let mut same_site = false;
    for attr in parts {
        let attr = attr.trim();
        if attr.is_empty() {
            continue;
        }
        let (key, _val) = match attr.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (attr, ""),
        };
        if key.eq_ignore_ascii_case("Secure") {
            secure = true;
        } else if key.eq_ignore_ascii_case("HttpOnly") {
            http_only = true;
        } else if key.eq_ignore_ascii_case("SameSite") {
            same_site = true;
        }
    }

    ParsedSetCookie {
        name,
        secure,
        http_only,
        same_site,
    }
}

fn is_session_like(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SESSION_LIKE_NAME_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Exact GET URL used by [`check_open_redirect`] for one parameter name.
/// The prover must call this (not a parallel formatter) so the signed
/// exchange's request URI is byte-identical to the classifier's probe URI.
pub fn open_redirect_probe_url(host: &str, param: &str) -> String {
    format!(
        "http://{host}/redirect?{param}={}",
        urlencoding_minimal(OPEN_REDIRECT_PROBE_URL)
    )
}

/// Minimal query encoding so `:` `/` stay readable in logs while still
/// forming a valid request URI. Spaces and reserved separators are escaped.
fn urlencoding_minimal(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b':' | b'/' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::Duration;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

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

    fn classes_of(candidates: &[Candidate]) -> Vec<VulnClass> {
        let mut v: Vec<_> = candidates
            .iter()
            .map(|c| c.finding_draft.vuln_class)
            .collect();
        v.sort_by_key(|c| format!("{c:?}"));
        v
    }

    // ---- real fixture stack (8083 good / 8084 bad) ----------------------

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_good_host_produces_zero_header_and_cookie_findings() {
        let host = "localhost:8083";
        let token = token_for(vec![host]);
        let http = Client::new();

        let candidates = check_response_hygiene(host, &http, &token)
            .await
            .expect("good-host hygiene GET must succeed");
        assert!(
            candidates.is_empty(),
            "hygiene-good-host must produce zero findings, got: {:?}",
            classes_of(&candidates)
        );
    }

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_bad_host_produces_missing_headers_and_clickjacking() {
        let host = "localhost:8084";
        let token = token_for(vec![host]);
        let http = Client::new();

        let candidates = check_response_hygiene(host, &http, &token)
            .await
            .expect("bad-host hygiene GET must succeed");
        let classes = classes_of(&candidates);

        assert!(
            classes.contains(&VulnClass::MissingSecurityHeaders),
            "bad host must flag MissingSecurityHeaders, got {classes:?}"
        );
        assert!(
            classes.contains(&VulnClass::ClickjackingExposure),
            "bad host must flag ClickjackingExposure, got {classes:?}"
        );
        // HTTP fixture: missing HSTS must NOT be required / must not be the
        // only signal — scheme is http so HSTS absence is out of scope.
        assert!(
            !classes.contains(&VulnClass::InsecureCookie),
            "bad host serves no Set-Cookie; InsecureCookie must stay quiet, got {classes:?}"
        );
    }

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_cors_endpoint_is_flagged_for_reflected_origin_with_credentials() {
        let host = "localhost:8084";
        let token = token_for(vec![host]);
        let http = Client::new();

        let candidates = check_cors(host, &http, &token)
            .await
            .expect("CORS probe must succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::CorsMisconfiguration
        );
        assert_eq!(candidates[0].finding_draft.severity, Severity::High);
        assert_eq!(candidates[0].confidence, Confidence::Confirmed);
    }

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_open_redirect_endpoint_is_flagged() {
        let host = "localhost:8084";
        let token = token_for(vec![host]);
        let http = Client::new();

        let candidates = check_open_redirect(host, &http, &token)
            .await
            .expect("open-redirect probe must succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::OpenRedirect
        );
        assert_eq!(
            candidates[0].finding_draft.evidence.extra["location"],
            serde_json::json!(OPEN_REDIRECT_PROBE_URL)
        );
    }

    // ---- wiremock: CORS wildcard without credentials --------------------

    #[tokio::test]
    async fn cors_wildcard_without_credentials_is_not_flagged() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/cors"))
            .and(header("origin", CORS_PROBE_ORIGIN))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Access-Control-Allow-Origin", "*")
                    // deliberately NO Access-Control-Allow-Credentials
                    .set_body_string("{}"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();

        let candidates = check_cors(&host, &http, &token)
            .await
            .expect("CORS probe must succeed");
        assert!(
            candidates.is_empty(),
            "ACAO:* without credentials must not be flagged as CorsMisconfiguration, got {:?}",
            classes_of(&candidates)
        );
    }

    #[tokio::test]
    async fn cors_reflected_origin_with_credentials_is_flagged_on_wiremock() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/cors"))
            .and(header("origin", CORS_PROBE_ORIGIN))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Access-Control-Allow-Origin", CORS_PROBE_ORIGIN)
                    .insert_header("Access-Control-Allow-Credentials", "true")
                    .set_body_string("{}"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();

        let candidates = check_cors(&host, &http, &token)
            .await
            .expect("CORS probe must succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::CorsMisconfiguration
        );
    }

    // ---- wiremock: open redirect ----------------------------------------

    #[tokio::test]
    async fn open_redirect_to_probe_url_is_flagged() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/redirect"))
            .and(query_param("url", OPEN_REDIRECT_PROBE_URL))
            .respond_with(
                ResponseTemplate::new(302).insert_header("Location", OPEN_REDIRECT_PROBE_URL),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();

        let candidates = check_open_redirect(&host, &http, &token)
            .await
            .expect("open-redirect probe must succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::OpenRedirect
        );
    }

    #[tokio::test]
    async fn same_origin_redirect_is_not_flagged() {
        let mock_server = MockServer::start().await;
        // Every param the scanner tries gets a same-origin Location.
        for param in OPEN_REDIRECT_PARAM_NAMES {
            Mock::given(method("GET"))
                .and(path("/redirect"))
                .and(query_param(*param, OPEN_REDIRECT_PROBE_URL))
                .respond_with(ResponseTemplate::new(302).insert_header("Location", "/local-only"))
                .mount(&mock_server)
                .await;
        }

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();

        let candidates = check_open_redirect(&host, &http, &token)
            .await
            .expect("open-redirect probe must succeed");
        assert!(
            candidates.is_empty(),
            "same-origin Location must not be flagged, got {:?}",
            classes_of(&candidates)
        );
    }

    // ---- wiremock: cookies + headers ------------------------------------

    #[tokio::test]
    async fn insecure_session_cookie_is_flagged_secure_one_is_not() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "Set-Cookie",
                        "session=abc; Path=/", // missing Secure/HttpOnly/SameSite
                    )
                    .append_header(
                        "Set-Cookie",
                        "theme=dark; Path=/", // not session-like
                    )
                    .insert_header("Content-Security-Policy", "default-src 'self'")
                    .insert_header("X-Content-Type-Options", "nosniff")
                    .insert_header("X-Frame-Options", "DENY")
                    .set_body_string("ok"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();

        let candidates = check_response_hygiene(&host, &http, &token)
            .await
            .expect("hygiene GET must succeed");
        let cookie_findings: Vec<_> = candidates
            .iter()
            .filter(|c| c.finding_draft.vuln_class == VulnClass::InsecureCookie)
            .collect();
        assert_eq!(cookie_findings.len(), 1);
        assert_eq!(
            cookie_findings[0].finding_draft.evidence.extra["cookie_name"],
            serde_json::json!("session")
        );
    }

    #[tokio::test]
    async fn csp_frame_ancestors_none_prevents_clickjacking_finding() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200)
                    // No X-Frame-Options, but CSP frame-ancestors 'none'.
                    .insert_header(
                        "Content-Security-Policy",
                        "default-src 'self'; frame-ancestors 'none'",
                    )
                    .insert_header("X-Content-Type-Options", "nosniff")
                    .set_body_string("ok"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();

        let candidates = check_response_hygiene(&host, &http, &token)
            .await
            .expect("hygiene GET must succeed");
        assert!(
            !classes_of(&candidates).contains(&VulnClass::ClickjackingExposure),
            "CSP frame-ancestors 'none' must count as framing denial, got {:?}",
            classes_of(&candidates)
        );
    }

    #[tokio::test]
    async fn csp_frame_ancestors_self_and_host_wildcard_is_treated_as_protected() {
        // `*.example.com` is a host-part wildcard, not the CSP "any origin"
        // token `*`. Token-splitting must not confuse the two.
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "Content-Security-Policy",
                        "default-src 'self'; frame-ancestors 'self' *.example.com",
                    )
                    .insert_header("X-Content-Type-Options", "nosniff")
                    .set_body_string("ok"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();

        let candidates = check_response_hygiene(&host, &http, &token)
            .await
            .expect("hygiene GET must succeed");
        assert!(
            !classes_of(&candidates).contains(&VulnClass::ClickjackingExposure),
            "frame-ancestors 'self' *.example.com is an allow-list (no bare * token) \
             and must suppress ClickjackingExposure, got {:?}",
            classes_of(&candidates)
        );
    }

    #[tokio::test]
    async fn csp_frame_ancestors_bare_star_does_not_suppress_clickjacking() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "Content-Security-Policy",
                        "default-src 'self'; frame-ancestors *",
                    )
                    .insert_header("X-Content-Type-Options", "nosniff")
                    .set_body_string("ok"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();

        let candidates = check_response_hygiene(&host, &http, &token)
            .await
            .expect("hygiene GET must succeed");
        assert!(
            classes_of(&candidates).contains(&VulnClass::ClickjackingExposure),
            "bare frame-ancestors * still allows any framer and must be flagged, got {:?}",
            classes_of(&candidates)
        );
    }

    #[tokio::test]
    async fn out_of_scope_host_is_rejected_before_any_request() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec!["totally-different.example.com"]);
        let http = Client::new();

        let err = check_response_hygiene(&host, &http, &token)
            .await
            .expect_err("out-of-scope host must fail assert_in_scope");
        let _ = err;
        let received = mock_server.received_requests().await.unwrap();
        assert!(received.is_empty());
    }

    #[test]
    fn session_like_heuristic_matches_documented_markers() {
        assert!(is_session_like("SESSIONID"));
        assert!(is_session_like("auth_token"));
        assert!(is_session_like("jwt"));
        assert!(!is_session_like("theme"));
        assert!(!is_session_like("lang"));
    }
}
