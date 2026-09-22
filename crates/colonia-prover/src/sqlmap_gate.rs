//! Active SQLi confirmation via sqlmapapi (Milestone 3).
//!
//! # Load-bearing guards
//! Driving sqlmap is Colonia's first **active** action against a target.
//! Every path that can reach the sqlmap REST API must independently pass
//! **both**:
//! 1. [`colonia_common::scope::assert_in_scope`]
//! 2. [`colonia_common::scope::assert_active_exploitation_authorized`]
//!
//! in that order. Domain-scan permission alone is never enough. The outer
//! [`prove_sql_injection`] entry and the inner [`run_sqlmap_scan`] (the
//! function that actually talks to sqlmap) each re-check both — never
//! assume the caller already checked (same defense-in-depth lesson as the
//! Val B NeedsProof guards on `prove_single_exchange`).
//!
//! # Outcomes (Val B discipline)
//! - sqlmap confirms injectable → [`RawExchangeProof`] (config JSON /
//!   result JSON) → [`SignedArtifact`]
//! - sqlmap completes, not injectable → clean refusal
//!   ([`SQLMAP_NOT_INJECTABLE_PREFIX`]), not an error conflated with failure
//! - sqlmap API errors / times out / never completes → distinct refusal
//!   ([`SQLMAP_UNREACHABLE_PREFIX`])
//!
//! Evidence is never `HttpReplayProof`: `--replay` must not re-inject.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use colonia_common::artifact::SignedArtifact;
use colonia_common::finding::VulnClass;
use colonia_common::proof::RawExchangeProof;
use colonia_common::scope::{ScopeToken, assert_active_exploitation_authorized, assert_in_scope};
use colonia_common::sqlmap_contract::{SQLMAP_MAX_RISK, SqlmapScanConfig, SqlmapScanResult};
use colonia_common::validator_contract::{Candidate, Confidence};
use ed25519_dalek::SigningKey;
use reqwest::Client;
use serde_json::{Value, json};

/// Clean refusal when sqlmap finishes and reports the parameter is not
/// injectable. Distinct from unreachable / unauthorized / out-of-scope.
pub const SQLMAP_NOT_INJECTABLE_PREFIX: &str = "sqlmap not injectable:";

/// sqlmap API transport failure, HTTP error, malformed response, poll
/// timeout, or task never reaching `terminated`. Distinct from not-injectable.
pub const SQLMAP_UNREACHABLE_PREFIX: &str = "sqlmap unreachable:";

/// sqlmapapi connection settings (fixture: host port 8776 + basic auth).
#[derive(Debug, Clone)]
pub struct SqlmapApiConfig {
    pub base_url: String,
    pub username: String,
    pub password: String,
    pub poll_interval: Duration,
    pub max_poll_attempts: u32,
}

impl SqlmapApiConfig {
    /// Defaults suitable for the local `sqlmap-api-host` fixture.
    pub fn local_fixture(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            base_url: "http://127.0.0.1:8776".to_string(),
            username: username.into(),
            password: password.into(),
            poll_interval: Duration::from_secs(2),
            max_poll_attempts: 90,
        }
    }

    /// Load from `SQLMAP_API_BASE_URL` (optional), `SQLMAP_API_USERNAME`,
    /// `SQLMAP_API_PASSWORD`. Returns `None` if username or password is
    /// missing — callers must fail closed rather than talk to an open API.
    pub fn from_env() -> Option<Self> {
        let username = std::env::var("SQLMAP_API_USERNAME").ok()?;
        let password = std::env::var("SQLMAP_API_PASSWORD").ok()?;
        if username.is_empty() || password.is_empty() {
            return None;
        }
        let base_url = std::env::var("SQLMAP_API_BASE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8776".to_string());
        Some(Self {
            base_url,
            username,
            password,
            poll_interval: Duration::from_secs(2),
            max_poll_attempts: 90,
        })
    }
}

/// Prove a [`VulnClass::SqlInjection`] candidate via sqlmapapi and sign.
///
/// Outer gate: `assert_in_scope` then `assert_active_exploitation_authorized`
/// before building a config or calling [`run_sqlmap_scan`].
pub async fn prove_sql_injection(
    token: &ScopeToken,
    candidate: &Candidate,
    http: &Client,
    signing_key: &SigningKey,
    api: &SqlmapApiConfig,
) -> Result<SignedArtifact> {
    if candidate.finding_draft.vuln_class != VulnClass::SqlInjection {
        bail!(
            "prove_sql_injection only handles VulnClass::SqlInjection, got {:?}",
            candidate.finding_draft.vuln_class
        );
    }

    let host = candidate.finding_draft.target.as_str();
    assert_in_scope(token, host).context("sqlmap prove: assert_in_scope")?;
    assert_active_exploitation_authorized(token)
        .context("sqlmap prove: assert_active_exploitation_authorized")?;

    let (target_url, parameter) = extract_target_and_parameter(candidate)?;
    // Also pin the URL authority to the same scope token — never let
    // evidence.extra point sqlmap at an out-of-scope host.
    let url_host = url_authority_host(&target_url)?;
    assert_in_scope(token, &url_host).context("sqlmap prove: target_url host assert_in_scope")?;

    let config = SqlmapScanConfig::new(target_url, parameter, SQLMAP_MAX_RISK, 3)
        .context("building SqlmapScanConfig")?;

    let scan = match run_sqlmap_scan(token, host, &config, http, api).await {
        Ok(scan) => scan,
        Err(err) => {
            let msg = err.to_string();
            // Preserve distinct prefixes already attached by run_sqlmap_scan.
            if msg.contains(SQLMAP_UNREACHABLE_PREFIX)
                || msg.contains("not covered")
                || msg.contains("does not authorize active exploitation")
            {
                return Err(err);
            }
            bail!("{SQLMAP_UNREACHABLE_PREFIX} {msg}");
        }
    };

    if !scan.injectable {
        bail!(
            "{SQLMAP_NOT_INJECTABLE_PREFIX} sqlmap completed with injectable=false \
             for parameter '{}' on {}",
            config.parameter(),
            config.target_url()
        );
    }

    let request_json =
        serde_json::to_string(&config).context("serializing SqlmapScanConfig for evidence")?;
    let response_json =
        serde_json::to_string(&scan).context("serializing SqlmapScanResult for evidence")?;
    let proof = RawExchangeProof::from_utf8_exchange(request_json, response_json);

    Ok(SignedArtifact::sign(
        candidate.finding_draft.clone(),
        &proof,
        signing_key,
    ))
}

/// The function that **actually** talks to sqlmapapi.
///
/// Independent second guard (defense in depth): re-checks
/// `assert_in_scope` then `assert_active_exploitation_authorized` before
/// any HTTP request to the sqlmap API. Callers that bypass
/// [`prove_sql_injection`] / [`crate::prove_and_sign`] still cannot reach
/// sqlmap without both permissions.
pub async fn run_sqlmap_scan(
    token: &ScopeToken,
    target_host: &str,
    config: &SqlmapScanConfig,
    http: &Client,
    api: &SqlmapApiConfig,
) -> Result<SqlmapScanResult> {
    assert_in_scope(token, target_host)
        .context("run_sqlmap_scan: assert_in_scope (independent guard)")?;
    assert_active_exploitation_authorized(token)
        .context("run_sqlmap_scan: assert_active_exploitation_authorized (independent guard)")?;

    let url_host = url_authority_host(config.target_url())?;
    assert_in_scope(token, &url_host)
        .context("run_sqlmap_scan: config target_url host assert_in_scope")?;

    let task_id = sqlmap_create_task(http, api)
        .await
        .with_context(|| format!("{SQLMAP_UNREACHABLE_PREFIX} creating sqlmap task"))?;

    sqlmap_start_scan(http, api, &task_id, config)
        .await
        .with_context(|| format!("{SQLMAP_UNREACHABLE_PREFIX} starting sqlmap scan"))?;

    sqlmap_poll_until_terminated(http, api, &task_id)
        .await
        .with_context(|| format!("{SQLMAP_UNREACHABLE_PREFIX} polling sqlmap status"))?;

    let raw = sqlmap_fetch_data(http, api, &task_id)
        .await
        .with_context(|| format!("{SQLMAP_UNREACHABLE_PREFIX} fetching sqlmap data"))?;

    Ok(parse_sqlmap_data(raw))
}

fn extract_target_and_parameter(candidate: &Candidate) -> Result<(String, String)> {
    let extra = &candidate.finding_draft.evidence.extra;
    let target_url = extra
        .get("target_url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SqlInjection candidate missing evidence.extra.target_url"))?
        .to_string();
    let parameter = extra
        .get("parameter")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SqlInjection candidate missing evidence.extra.parameter"))?
        .to_string();
    Ok((target_url, parameter))
}

/// Host (authority without userinfo) from an `http://` / `https://` URL.
fn url_authority_host(url: &str) -> Result<String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(|| anyhow::anyhow!("sqlmap target_url must be http(s): {url}"))?;
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or_else(|| anyhow::anyhow!("sqlmap target_url missing authority: {url}"))?;
    if authority.is_empty() {
        bail!("sqlmap target_url has empty authority: {url}");
    }
    // Drop userinfo if present (rare); keep host:port for scope matching.
    let host = authority.rsplit('@').next().unwrap_or(authority);
    Ok(host.to_string())
}

async fn sqlmap_create_task(http: &Client, api: &SqlmapApiConfig) -> Result<String> {
    let url = format!("{}/task/new", api.base_url.trim_end_matches('/'));
    let resp = http
        .get(&url)
        .basic_auth(&api.username, Some(&api.password))
        .send()
        .await
        .context("GET /task/new")?;
    if !resp.status().is_success() {
        bail!("GET /task/new returned HTTP {}", resp.status());
    }
    let body: Value = resp.json().await.context("decoding /task/new JSON")?;
    if body.get("success") != Some(&json!(true)) {
        bail!("/task/new success!=true: {body}");
    }
    body.get("taskid")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("/task/new missing taskid: {body}"))
}

async fn sqlmap_start_scan(
    http: &Client,
    api: &SqlmapApiConfig,
    task_id: &str,
    config: &SqlmapScanConfig,
) -> Result<()> {
    let url = format!(
        "{}/scan/{task_id}/start",
        api.base_url.trim_end_matches('/')
    );
    // Only the pre-scoped URL + single parameter, plus structural risk/level
    // and batch. Never widen the attack surface here.
    let body = json!({
        "url": config.target_url(),
        "testParameter": config.parameter(),
        "risk": config.risk(),
        "level": config.level(),
        "batch": true,
    });
    let resp = http
        .post(&url)
        .basic_auth(&api.username, Some(&api.password))
        .json(&body)
        .send()
        .await
        .context("POST /scan/.../start")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("POST /scan/.../start returned HTTP {status}: {text}");
    }
    let body: Value = resp.json().await.context("decoding /scan/.../start JSON")?;
    if body.get("success") != Some(&json!(true)) {
        bail!("/scan/.../start success!=true: {body}");
    }
    Ok(())
}

async fn sqlmap_poll_until_terminated(
    http: &Client,
    api: &SqlmapApiConfig,
    task_id: &str,
) -> Result<()> {
    let url = format!(
        "{}/scan/{task_id}/status",
        api.base_url.trim_end_matches('/')
    );
    for attempt in 0..api.max_poll_attempts {
        let resp = http
            .get(&url)
            .basic_auth(&api.username, Some(&api.password))
            .send()
            .await
            .with_context(|| format!("GET /scan/.../status (attempt {attempt})"))?;
        if !resp.status().is_success() {
            bail!(
                "GET /scan/.../status returned HTTP {} (attempt {attempt})",
                resp.status()
            );
        }
        let body: Value = resp
            .json()
            .await
            .context("decoding /scan/.../status JSON")?;
        let status = body.get("status").and_then(|v| v.as_str()).unwrap_or("");
        match status {
            "terminated" => return Ok(()),
            "running" | "not running" => {
                // "not running" briefly before the engine attaches is ok;
                // keep polling until terminated or attempts exhausted.
            }
            other => {
                bail!("unexpected sqlmap status {other:?}: {body}");
            }
        }
        tokio::time::sleep(api.poll_interval).await;
    }
    bail!(
        "sqlmap task {task_id} did not reach terminated within {} attempts",
        api.max_poll_attempts
    )
}

async fn sqlmap_fetch_data(http: &Client, api: &SqlmapApiConfig, task_id: &str) -> Result<Value> {
    let url = format!("{}/scan/{task_id}/data", api.base_url.trim_end_matches('/'));
    let resp = http
        .get(&url)
        .basic_auth(&api.username, Some(&api.password))
        .send()
        .await
        .context("GET /scan/.../data")?;
    if !resp.status().is_success() {
        bail!("GET /scan/.../data returned HTTP {}", resp.status());
    }
    let body: Value = resp.json().await.context("decoding /scan/.../data JSON")?;
    if body.get("success") != Some(&json!(true)) {
        bail!("/scan/.../data success!=true: {body}");
    }
    Ok(body)
}

/// Parse sqlmapapi `/scan/{id}/data` into [`SqlmapScanResult`].
///
/// Injectable iff a TECHNIQUES payload is present with a non-empty value
/// (numeric `type == 1` and/or `type_name == "TECHNIQUES"`). Empty `data`
/// → not injectable.
fn parse_sqlmap_data(raw: Value) -> SqlmapScanResult {
    let mut injectable = false;
    let mut dbms: Option<String> = None;
    let mut technique: Option<String> = None;

    if let Some(items) = raw.get("data").and_then(|d| d.as_array()) {
        for item in items {
            let type_num = item.get("type").and_then(|t| t.as_u64());
            let type_name = item.get("type_name").and_then(|t| t.as_str());
            let is_techniques = type_num == Some(1) || type_name == Some("TECHNIQUES");
            if !is_techniques {
                continue;
            }
            let Some(value) = item.get("value") else {
                continue;
            };
            let non_empty = match value {
                Value::Array(a) => !a.is_empty(),
                Value::Object(o) => !o.is_empty(),
                _ => false,
            };
            if !non_empty {
                continue;
            }
            injectable = true;
            if dbms.is_none() {
                dbms = first_injection_dbms(value);
            }
            if technique.is_none() {
                technique = first_injection_technique(value);
            }
        }
    }

    SqlmapScanResult {
        injectable,
        dbms,
        technique,
        raw_result_json: raw,
    }
}

fn first_injection_dbms(value: &Value) -> Option<String> {
    if let Some(arr) = value.as_array() {
        for point in arr {
            if let Some(db) = point.get("dbms").and_then(|v| v.as_str()) {
                return Some(db.to_string());
            }
        }
    }
    None
}

fn first_injection_technique(value: &Value) -> Option<String> {
    if let Some(arr) = value.as_array() {
        for point in arr {
            if let Some(data) = point.get("data").and_then(|d| d.as_array()) {
                for tech in data {
                    if let Some(name) = tech.get("technique").and_then(|v| v.as_str()) {
                        return Some(name.to_string());
                    }
                }
            }
            // Older sqlmap: data is a map keyed by technique id.
            if let Some(data) = point.get("data").and_then(|d| d.as_object()) {
                for (_k, tech) in data {
                    if let Some(title) = tech.get("title").and_then(|v| v.as_str()) {
                        return Some(title.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Used by [`crate::prove_and_sign`]: SqlInjection NeedsProof is gated by
/// sqlmap + active-exploitation auth, **not** by TriageEngine.
pub(crate) fn sql_injection_skips_triage(candidate: &Candidate) -> bool {
    candidate.finding_draft.vuln_class == VulnClass::SqlInjection
        && candidate.confidence == Confidence::NeedsProof
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, Utc};
    use colonia_common::finding::{Evidence, Finding, Severity};
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::validator_contract::Confidence;
    use serde_json::json;
    use uuid::Uuid;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn token_for(domains: Vec<&str>, active: bool) -> ScopeToken {
        let signing_key = generate_dev_keypair();
        let issued_at = Utc::now();
        let expires_at = issued_at + ChronoDuration::hours(1);
        ScopeToken::sign_new_with_active_exploitation(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            active,
            &signing_key,
        )
    }

    fn sqli_candidate(host: &str, target_url: &str, parameter: &str) -> Candidate {
        Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: host.to_string(),
                vuln_class: VulnClass::SqlInjection,
                severity: Severity::High,
                discovered_at: Utc::now(),
                evidence: Evidence {
                    raw_request: Some(format!("GET {target_url}")),
                    raw_response: None,
                    extra: json!({
                        "target_url": target_url,
                        "parameter": parameter,
                    }),
                },
            },
            confidence: Confidence::NeedsProof,
        }
    }

    fn api_for(mock: &MockServer) -> SqlmapApiConfig {
        SqlmapApiConfig {
            base_url: mock.uri(),
            username: "test-user".into(),
            password: "test-pass".into(),
            poll_interval: Duration::from_millis(10),
            max_poll_attempts: 20,
        }
    }

    #[test]
    fn parse_empty_data_is_not_injectable() {
        let raw = json!({"success": true, "data": [], "error": []});
        let parsed = parse_sqlmap_data(raw);
        assert!(!parsed.injectable);
    }

    #[test]
    fn parse_techniques_payload_is_injectable() {
        let raw = json!({
            "success": true,
            "data": [{
                "status": 1,
                "type": 1,
                "type_name": "TECHNIQUES",
                "value": [{
                    "place": "GET",
                    "parameter": "id",
                    "dbms": "SQLite",
                    "data": [{
                        "technique": "boolean-based blind",
                        "title": "AND boolean-based blind"
                    }]
                }]
            }],
            "error": []
        });
        let parsed = parse_sqlmap_data(raw);
        assert!(parsed.injectable);
        assert_eq!(parsed.dbms.as_deref(), Some("SQLite"));
        assert_eq!(parsed.technique.as_deref(), Some("boolean-based blind"));
    }

    #[tokio::test]
    async fn not_authorized_refuses_before_any_sqlmap_api_call() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "taskid": "should-never-be-created"
            })))
            .expect(0)
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;

        let host = "localhost:8088";
        let token = token_for(vec![host, "localhost"], false);
        let http = Client::new();
        let api = api_for(&mock);
        let config =
            SqlmapScanConfig::new(format!("http://{host}/product?id=1"), "id", 1, 3).unwrap();

        let err = run_sqlmap_scan(&token, host, &config, &http, &api)
            .await
            .expect_err("must refuse without active_exploitation_authorized");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("does not authorize active exploitation")
                || msg.contains("active_exploitation_authorized=false"),
            "must be the active-exploitation refusal, got: {msg}"
        );
        assert!(
            !msg.contains("not covered"),
            "must not be conflated with out-of-scope, got: {msg}"
        );
    }

    #[tokio::test]
    async fn out_of_scope_refuses_before_any_sqlmap_api_call_with_distinct_reason() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;

        let token = token_for(vec!["other.example.com"], true);
        let http = Client::new();
        let api = api_for(&mock);
        let config =
            SqlmapScanConfig::new("http://localhost:8088/product?id=1", "id", 1, 3).unwrap();

        let err = run_sqlmap_scan(&token, "localhost:8088", &config, &http, &api)
            .await
            .expect_err("must refuse out of scope");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("not covered") || msg.contains("OutOfScope") || msg.contains("scope"),
            "must be out-of-scope, got: {msg}"
        );
        assert!(
            !msg.contains("does not authorize active exploitation"),
            "must not be conflated with not-authorized, got: {msg}"
        );
    }

    #[tokio::test]
    async fn authorized_not_injectable_is_clean_refusal_after_scan() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/task/new"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "taskid": "task-safe"
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/scan/.+/start$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "engineid": 1
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/status$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "status": "terminated",
                "returncode": 0
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/data$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "data": [],
                "error": []
            })))
            .expect(1)
            .mount(&mock)
            .await;

        let host = "localhost:8088";
        let token = token_for(vec![host, "localhost"], true);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let api = api_for(&mock);
        let candidate = sqli_candidate(host, &format!("http://{host}/product-safe?id=1"), "id");

        let err = prove_sql_injection(&token, &candidate, &http, &signing_key, &api)
            .await
            .expect_err("not injectable must cleanly refuse");
        let msg = err.to_string();
        assert!(
            msg.contains(SQLMAP_NOT_INJECTABLE_PREFIX),
            "must use not-injectable prefix, got: {msg}"
        );
        assert!(
            !msg.contains(SQLMAP_UNREACHABLE_PREFIX),
            "must not conflate with unreachable, got: {msg}"
        );
    }

    #[tokio::test]
    async fn authorized_injectable_yields_signed_raw_exchange_artifact() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/task/new"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "taskid": "task-vuln"
            })))
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/scan/.+/start$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "engineid": 2
            })))
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/status$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "status": "terminated",
                "returncode": 0
            })))
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/data$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "data": [{
                    "status": 1,
                    "type": 1,
                    "type_name": "TECHNIQUES",
                    "value": [{
                        "place": "GET",
                        "parameter": "id",
                        "dbms": "SQLite",
                        "data": [{"technique": "boolean-based blind", "title": "AND boolean-based blind"}]
                    }]
                }],
                "error": []
            })))
            .mount(&mock)
            .await;

        let host = "localhost:8088";
        let token = token_for(vec![host, "localhost"], true);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let api = api_for(&mock);
        let candidate = sqli_candidate(host, &format!("http://{host}/product?id=1"), "id");

        let artifact = prove_sql_injection(&token, &candidate, &http, &signing_key, &api)
            .await
            .expect("injectable must sign");
        artifact.verify().expect("artifact must self-verify");
        assert_eq!(artifact.proof_kind, "raw-exchange");
        assert_eq!(artifact.finding.vuln_class, VulnClass::SqlInjection);
    }

    #[tokio::test]
    async fn sqlmap_api_unreachable_is_distinct_refusal() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/task/new"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .expect(1)
            .mount(&mock)
            .await;

        let host = "localhost:8088";
        let token = token_for(vec![host, "localhost"], true);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let api = api_for(&mock);
        let candidate = sqli_candidate(host, &format!("http://{host}/product?id=1"), "id");

        let err = prove_sql_injection(&token, &candidate, &http, &signing_key, &api)
            .await
            .expect_err("API failure must refuse");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(SQLMAP_UNREACHABLE_PREFIX),
            "must use unreachable prefix, got: {msg}"
        );
        assert!(
            !msg.contains(SQLMAP_NOT_INJECTABLE_PREFIX),
            "must not conflate with not-injectable, got: {msg}"
        );
    }

    #[tokio::test]
    async fn direct_run_sqlmap_scan_cannot_bypass_active_exploitation_guard() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;

        let host = "localhost:8088";
        let token = token_for(vec![host], false);
        let http = Client::new();
        let api = api_for(&mock);
        let config =
            SqlmapScanConfig::new(format!("http://{host}/product?id=1"), "id", 1, 3).unwrap();

        let err = run_sqlmap_scan(&token, host, &config, &http, &api)
            .await
            .expect_err("direct call must still refuse");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("independent guard")
                || msg.contains("does not authorize active exploitation"),
            "independent guard must refuse, got: {msg}"
        );
    }
}
