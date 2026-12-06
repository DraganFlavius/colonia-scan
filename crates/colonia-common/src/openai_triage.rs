//! Live OpenAI Structured Outputs client for [`crate::triage_contract::TriageEngine`].
//!
//! # API choice (verified against current OpenAI docs, not training memory)
//! **Chat Completions** with
//! `response_format: { type: "json_schema", json_schema: { strict: true, … } }`
//! rather than the Responses API's `text.format`. Reasons:
//! - This workspace already centers on plain [`reqwest`] JSON POSTs; Chat
//!   Completions has the most battle-tested hand-rolled request shape and
//!   the clearest `message.refusal` field for Structured Outputs refusals.
//! - Official Rust SDK support (`async-openai`) also centers Completions;
//!   we deliberately stay on `reqwest` to avoid another transitive surface
//!   in `colonia-common`, matching how NVD/HTTP probes are done elsewhere.
//!
//! # Model
//! Default [`DEFAULT_TRIAGE_MODEL`] = `gpt-5-nano`: live on this project's
//! OpenAI account (`GET /v1/models`), supports Chat Completions Structured
//! Outputs, and is OpenAI's fastest/cheapest GPT-5 tier — appropriate for a
//! per-candidate yes/no with short reasoning. Prefer the GPT-5 family over
//! still-listed GPT-4o aliases for new work. See `CONTRACT.md`.
//!
//! # Failure modes (three distinct paths)
//! 1. [`TriageError::Network`] — transport, non-success HTTP, missing key.
//! 2. [`TriageError::Refusal`] — `choices[0].message.refusal` is set.
//! 3. [`TriageError::MalformedResponse`] — body/`content` not parseable as
//!    [`TriageModelOutput`] after one retry.
//!
//! # What leaves the machine
//! Nothing is sent unless the operator asked for it (`colonia run --triage`),
//! and the context is redacted first: [`crate::egress::EgressContext`] is the
//! only thing the prompt builder accepts, so a secret value cannot be put on
//! the wire by mistake. Every message that is sent (including a retry) is
//! recorded in an in-memory ledger, [`OpenAiTriageEngine::egress_records`],
//! with the exact text of the user message and a hash of the request, so the
//! operator can show a client precisely what was shared.
//!
//! Enabled only with feature `openai-triage`.

use std::sync::Mutex;

use async_trait::async_trait;
use reqwest::Client;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::egress::{EgressContext, EgressReport};
use crate::http_body;
use crate::timestamp::Timestamp;
use crate::triage_contract::{
    TRIAGE_SCHEMA_NAME, TRIAGE_SYSTEM_PROMPT, TriageContext, TriageEngine, TriageError,
    TriageModelOutput, TriageVerdict, build_triage_user_prompt, triage_json_schema,
};

/// Environment variable for the OpenAI API key — never hardcoded.
pub const ENV_OPENAI_API_KEY: &str = "OPENAI_API_KEY";

/// Default Chat Completions endpoint.
pub const DEFAULT_OPENAI_CHAT_COMPLETIONS_URL: &str = "https://api.openai.com/v1/chat/completions";

/// Small, fast, Structured-Outputs-capable GPT-5 model for yes/no triage.
/// Picked from a live `GET /v1/models` on this account; documented in
/// `CONTRACT.md` (why not a larger reasoning model / why not GPT-4o-mini).
pub const DEFAULT_TRIAGE_MODEL: &str = "gpt-5-nano";

/// One message sent to the triage model, as it left the machine.
///
/// A malformed-response retry is a second message and gets its own record.
#[derive(Debug, Clone, Serialize)]
pub struct EgressRecord {
    pub sent_at: Timestamp,
    pub endpoint: String,
    pub model: String,
    pub vuln_class: &'static str,
    /// Size of the whole JSON request body, in bytes.
    pub request_bytes: usize,
    /// SHA-256 (hex) of the exact request body bytes.
    pub request_sha256: String,
    /// What was redacted or cut from the snippet before sending.
    pub report: EgressReport,
    /// The user message, verbatim. The system prompt is a constant of this
    /// build and is not repeated here.
    pub user_message: String,
}

/// Live [`TriageEngine`] backed by OpenAI Chat Completions + strict schema.
#[derive(Debug)]
pub struct OpenAiTriageEngine {
    http: Client,
    api_key: String,
    model: String,
    /// Overridable for wiremock.
    endpoint: String,
    ledger: Mutex<Vec<EgressRecord>>,
}

impl OpenAiTriageEngine {
    /// Read `OPENAI_API_KEY` and use production endpoint + [`DEFAULT_TRIAGE_MODEL`].
    pub fn from_env(http: Client) -> Result<Self, TriageError> {
        let api_key = std::env::var(ENV_OPENAI_API_KEY)
            .map_err(|_| TriageError::Network("OPENAI_API_KEY is not set".into()))?
            .trim()
            .to_string();
        if api_key.is_empty() {
            return Err(TriageError::Network(
                "OPENAI_API_KEY is set but empty".into(),
            ));
        }
        Ok(Self::with_config(
            http,
            api_key,
            DEFAULT_TRIAGE_MODEL.to_string(),
            DEFAULT_OPENAI_CHAT_COMPLETIONS_URL.to_string(),
        ))
    }

    /// Test / injection seam.
    pub fn with_config(http: Client, api_key: String, model: String, endpoint: String) -> Self {
        Self {
            http,
            api_key,
            model,
            endpoint,
            ledger: Mutex::new(Vec::new()),
        }
    }

    /// Every message sent so far, oldest first.
    pub fn egress_records(&self) -> Vec<EgressRecord> {
        self.ledger
            .lock()
            .map(|records| records.clone())
            .unwrap_or_default()
    }

    fn request_body(&self, user_message: &str) -> Value {
        json!({
            "model": self.model,
            "messages": [
                { "role": "system", "content": TRIAGE_SYSTEM_PROMPT },
                { "role": "user", "content": user_message }
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": TRIAGE_SCHEMA_NAME,
                    "strict": true,
                    "schema": triage_json_schema()
                }
            }
        })
    }

    async fn once(&self, egress: &EgressContext) -> Result<TriageVerdict, TriageError> {
        let user_message = build_triage_user_prompt(egress);
        let body = serde_json::to_vec(&self.request_body(&user_message))
            .map_err(|e| TriageError::Network(format!("encoding request: {e}")))?;
        let record = EgressRecord {
            sent_at: Timestamp::now(),
            endpoint: self.endpoint.clone(),
            model: self.model.clone(),
            vuln_class: egress.vuln_class().name(),
            request_bytes: body.len(),
            request_sha256: Sha256::digest(&body)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            report: egress.report(),
            user_message,
        };
        tracing::info!(
            endpoint = %record.endpoint,
            model = %record.model,
            vuln_class = record.vuln_class,
            bytes = record.request_bytes,
            redactions = ?record.report.redactions,
            truncated_chars = record.report.truncated_chars,
            "triage: sending a redacted excerpt to the triage model"
        );
        // Recorded before the send: an attempt that fails midway may still
        // have reached the other side.
        if let Ok(mut ledger) = self.ledger.lock() {
            ledger.push(record);
        }

        let response = self
            .http
            .post(&self.endpoint)
            .header("Authorization", format!("Bearer {}", self.api_key))
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| TriageError::Network(e.to_string()))?;

        let status = response.status();
        // A chat completion is a few KB; the cap only bounds a misbehaving
        // endpoint (`with_config` lets a caller point this client anywhere).
        let body_text = http_body::read_text(response, http_body::MAX_TARGET_BODY_BYTES)
            .await
            .map_err(|e| TriageError::Network(format!("reading body: {e}")))?;

        if !status.is_success() {
            return Err(TriageError::Network(format!(
                "OpenAI HTTP {status}: {}",
                truncate(&body_text, 240)
            )));
        }

        let body: Value = serde_json::from_str(&body_text)
            .map_err(|e| TriageError::MalformedResponse(format!("top-level JSON: {e}")))?;

        let message = body
            .pointer("/choices/0/message")
            .ok_or_else(|| TriageError::MalformedResponse("missing choices[0].message".into()))?;

        if let Some(refusal) = message.get("refusal").and_then(|v| v.as_str())
            && !refusal.is_empty()
        {
            return Err(TriageError::Refusal(refusal.to_string()));
        }

        let content = message
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                TriageError::MalformedResponse("message.content missing or not a string".into())
            })?;

        let parsed: TriageModelOutput = serde_json::from_str(content).map_err(|e| {
            TriageError::MalformedResponse(format!(
                "content schema: {e}; body={}",
                truncate(content, 160)
            ))
        })?;

        Ok(TriageVerdict {
            confirmed: parsed.vulnerable,
            reasoning: parsed.reasoning,
            model: self.model.clone(),
        })
    }
}

#[async_trait]
impl TriageEngine for OpenAiTriageEngine {
    async fn triage(&self, ctx: &TriageContext) -> Result<TriageVerdict, TriageError> {
        // Redact once, up front: a retry sends the same redacted message.
        let egress = EgressContext::from_context(ctx);
        match self.once(&egress).await {
            Ok(v) => Ok(v),
            Err(TriageError::MalformedResponse(first)) => {
                tracing::warn!(
                    error = %first,
                    "triage malformed response; retrying once"
                );
                match self.once(&egress).await {
                    Ok(v) => Ok(v),
                    Err(TriageError::MalformedResponse(second)) => {
                        Err(TriageError::MalformedResponse(format!(
                            "after retry: {second} (first: {first})"
                        )))
                    }
                    Err(other) => Err(other),
                }
            }
            Err(other) => Err(other),
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max).collect();
        format!("{t}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::VulnClass;
    use serde_json::json;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn sample_ctx() -> TriageContext {
        TriageContext {
            vuln_class: VulnClass::ReflectedXss,
            untrusted_snippet: r#"{"query":"<colonia-xss-probe-x>","results":[]}"#.into(),
            technical_signal: json!({
                "marker_reflected_raw": true,
                "content_type": "application/json"
            }),
            hint: Some("JSON context; undecidable without a client sink".into()),
        }
    }

    fn chat_ok(content: &str) -> Value {
        json!({
            "id": "chatcmpl-test",
            "object": "chat.completion",
            "model": "gpt-5-nano",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": content,
                    "refusal": null
                },
                "finish_reason": "stop"
            }]
        })
    }

    #[tokio::test]
    async fn a_response_over_the_size_cap_is_a_network_error_not_a_verdict() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![
                b' ';
                http_body::MAX_TARGET_BODY_BYTES
                    + 1
            ]))
            .mount(&server)
            .await;
        let engine = OpenAiTriageEngine::with_config(
            Client::new(),
            "test-key".into(),
            DEFAULT_TRIAGE_MODEL.into(),
            format!("{}/v1/chat/completions", server.uri()),
        );

        match engine.triage(&sample_ctx()).await {
            Err(TriageError::Network(msg)) => assert!(msg.contains("-byte cap"), "{msg}"),
            other => panic!(
                "expected a Network error about the cap, got {:?}",
                other.is_ok()
            ),
        }
    }

    #[tokio::test]
    async fn structured_success_maps_vulnerable_to_confirmed() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .and(header("Authorization", "Bearer test-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(chat_ok(
                r#"{"vulnerable":false,"reasoning":"JSON context only; no HTML sink observed"}"#,
            )))
            .expect(1)
            .mount(&server)
            .await;

        let engine = OpenAiTriageEngine::with_config(
            Client::new(),
            "test-key".into(),
            DEFAULT_TRIAGE_MODEL.into(),
            format!("{}/v1/chat/completions", server.uri()),
        );
        let v = engine.triage(&sample_ctx()).await.expect("ok");
        assert!(!v.confirmed);
        assert!(v.reasoning.contains("JSON"));
        assert_eq!(v.model, DEFAULT_TRIAGE_MODEL);
    }

    #[tokio::test]
    async fn refusal_is_distinct_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": null,
                        "refusal": "I'm sorry, I can't assist with that request."
                    }
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let engine = OpenAiTriageEngine::with_config(
            Client::new(),
            "test-key".into(),
            DEFAULT_TRIAGE_MODEL.into(),
            format!("{}/v1/chat/completions", server.uri()),
        );
        let err = engine.triage(&sample_ctx()).await.expect_err("refusal");
        match err {
            TriageError::Refusal(msg) => assert!(msg.contains("can't assist")),
            other => panic!("expected Refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn malformed_retries_once_then_fails() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(chat_ok("not-json")))
            .expect(2) // initial + one retry
            .mount(&server)
            .await;

        let engine = OpenAiTriageEngine::with_config(
            Client::new(),
            "test-key".into(),
            DEFAULT_TRIAGE_MODEL.into(),
            format!("{}/v1/chat/completions", server.uri()),
        );
        let err = engine.triage(&sample_ctx()).await.expect_err("malformed");
        match err {
            TriageError::MalformedResponse(msg) => assert!(msg.contains("after retry")),
            other => panic!("expected MalformedResponse, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn network_http_error_is_distinct() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
            .expect(1)
            .mount(&server)
            .await;

        let engine = OpenAiTriageEngine::with_config(
            Client::new(),
            "bad-key".into(),
            DEFAULT_TRIAGE_MODEL.into(),
            format!("{}/v1/chat/completions", server.uri()),
        );
        let err = engine.triage(&sample_ctx()).await.expect_err("401");
        match err {
            TriageError::Network(msg) => assert!(msg.contains("401")),
            other => panic!("expected Network, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn request_uses_strict_json_schema_not_json_object() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(chat_ok(r#"{"vulnerable":true,"reasoning":"ok"}"#)),
            )
            .mount(&server)
            .await;

        let engine = OpenAiTriageEngine::with_config(
            Client::new(),
            "test-key".into(),
            DEFAULT_TRIAGE_MODEL.into(),
            format!("{}/v1/chat/completions", server.uri()),
        );
        let _ = engine.triage(&sample_ctx()).await.expect("ok");

        let received = server.received_requests().await.expect("recorded");
        assert_eq!(received.len(), 1);
        let sent: Value = serde_json::from_slice(&received[0].body).expect("json body");
        assert_eq!(
            sent.pointer("/response_format/type")
                .and_then(|v| v.as_str()),
            Some("json_schema")
        );
        assert_eq!(
            sent.pointer("/response_format/json_schema/strict")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_ne!(
            sent.pointer("/response_format/type")
                .and_then(|v| v.as_str()),
            Some("json_object")
        );
    }

    fn secret_ctx() -> TriageContext {
        TriageContext {
            vuln_class: VulnClass::ExposedSecretFile,
            untrusted_snippet: "STRIPE_SECRET_KEY=sk_live_51COLONIAFIXTURExxHighEntropyLookalike0001AbCdEf\nAPI_KEY=hunter2hunter2hunter2".into(),
            technical_signal: json!({"path": "/.env", "status": 200}),
            hint: None,
        }
    }

    const LIVE_SECRET: &str = "51COLONIAFIXTURExxHighEntropyLookalike0001AbCdEf";
    const OTHER_SECRET: &str = "hunter2hunter2hunter2";

    fn engine_for(server: &MockServer) -> OpenAiTriageEngine {
        OpenAiTriageEngine::with_config(
            Client::new(),
            "test-key".into(),
            DEFAULT_TRIAGE_MODEL.into(),
            format!("{}/v1/chat/completions", server.uri()),
        )
    }

    /// The decisive property of O-07: whatever the engine receives, the bytes
    /// that reach the wire contain no secret value.
    #[tokio::test]
    async fn the_request_body_on_the_wire_carries_no_secret_value() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(chat_ok(r#"{"vulnerable":true,"reasoning":"ok"}"#)),
            )
            .mount(&server)
            .await;

        engine_for(&server).triage(&secret_ctx()).await.expect("ok");

        let received = server.received_requests().await.expect("recorded");
        let wire = String::from_utf8(received[0].body.clone()).expect("utf8 body");
        assert!(!wire.contains(LIVE_SECRET), "{wire}");
        assert!(!wire.contains(OTHER_SECRET), "{wire}");
        assert!(
            wire.contains("provider_prefix=sk_live_"),
            "the model needs the description of what was removed: {wire}"
        );
        assert!(wire.contains("STRIPE_SECRET_KEY"), "key names are kept");
        assert!(wire.contains("redacted-1-"));
    }

    /// A retry after a malformed answer is a second message; it must be just
    /// as redacted and must be recorded separately.
    #[tokio::test]
    async fn a_retry_is_redacted_and_recorded_like_the_first_message() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(chat_ok("not-json")))
            .expect(2)
            .mount(&server)
            .await;
        let engine = engine_for(&server);
        let _ = engine.triage(&secret_ctx()).await.expect_err("malformed");

        for request in server.received_requests().await.expect("recorded") {
            let wire = String::from_utf8(request.body).expect("utf8");
            assert!(!wire.contains(LIVE_SECRET) && !wire.contains(OTHER_SECRET));
        }
        let records = engine.egress_records();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].user_message, records[1].user_message);
    }

    /// The ledger is what the operator shows a client: it must describe the
    /// message that was actually sent, byte for byte, and hold no secret.
    #[tokio::test]
    async fn the_ledger_matches_what_was_sent() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(chat_ok(r#"{"vulnerable":false,"reasoning":"ok"}"#)),
            )
            .mount(&server)
            .await;
        let engine = engine_for(&server);
        engine.triage(&secret_ctx()).await.expect("ok");

        let received = server.received_requests().await.expect("recorded");
        let records = engine.egress_records();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.request_bytes, received[0].body.len());
        let expected_hash: String = Sha256::digest(&received[0].body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(record.request_sha256, expected_hash);
        let sent: Value = serde_json::from_slice(&received[0].body).expect("json");
        assert_eq!(
            sent.pointer("/messages/1/content").and_then(Value::as_str),
            Some(record.user_message.as_str())
        );
        assert_eq!(record.vuln_class, "ExposedSecretFile");
        assert_eq!(record.report.redactions["assigned_secret"], 2);
        let json = serde_json::to_string(&records).expect("serializable");
        assert!(!json.contains(LIVE_SECRET) && !json.contains(OTHER_SECRET));
    }

    /// An attempt that fails is still an attempt: it may have reached the
    /// other side, so it is in the ledger.
    #[tokio::test]
    async fn a_failed_attempt_is_recorded_too() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
            .mount(&server)
            .await;
        let engine = engine_for(&server);
        let _ = engine.triage(&secret_ctx()).await.expect_err("401");
        assert_eq!(engine.egress_records().len(), 1);
    }

    #[test]
    fn missing_env_key_is_network_error() {
        // Ensure we don't accidentally read a real key mid-test: use with_config
        // path for live calls; from_env is covered by constructing when unset.
        // Safety: only assert the error variant shape when env is empty-ish.
        let prev = std::env::var_os(ENV_OPENAI_API_KEY);
        // SAFETY: test process only; restored below.
        unsafe {
            std::env::remove_var(ENV_OPENAI_API_KEY);
        }
        let err = OpenAiTriageEngine::from_env(Client::new()).expect_err("no key");
        match err {
            TriageError::Network(msg) => assert!(msg.contains("OPENAI_API_KEY")),
            other => panic!("expected Network, got {other:?}"),
        }
        // restore
        unsafe {
            match prev {
                Some(v) => std::env::set_var(ENV_OPENAI_API_KEY, v),
                None => std::env::remove_var(ENV_OPENAI_API_KEY),
            }
        }
    }
}
