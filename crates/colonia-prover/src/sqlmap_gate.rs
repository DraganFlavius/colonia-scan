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
use colonia_common::http_body::{self, MAX_TARGET_BODY_BYTES};
use colonia_common::net_policy::AddressPolicy;
use colonia_common::proof::RawExchangeProof;
use colonia_common::scope::{ScopeToken, assert_active_exploitation_authorized, assert_in_scope};
use colonia_common::sqlmap_contract::{
    SQLMAP_MAX_LEVEL, SQLMAP_MAX_RISK, SqlmapScanConfig, SqlmapScanResult,
};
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

/// Emitted in `tracing::error!` and attached to the returned error chain when
/// both `/scan/{id}/stop` and `/scan/{id}/kill` fail after a client-side
/// give-up. Operator-visible: the sqlmap task may still be probing the target
/// unsupervised.
pub const SQLMAP_STOP_UNCONFIRMED_PREFIX: &str = "sqlmap stop/kill unconfirmed:";

/// Default sqlmap `--level` for the production prove path.
///
/// **Hardcoded** to [`SQLMAP_MAX_LEVEL`] (`3`) — the thoroughness ceiling
/// allowed by `sqlmap_contract` / Prompt C2 (not a safety dial; `--risk`
/// remains capped separately at [`SQLMAP_MAX_RISK`] = 1).
///
/// **Tradeoff — thoroughness vs. request volume / wall-clock.** Higher
/// `level` tells sqlmap to try more payload places and variants against the
/// *single* pre-scoped parameter, which increases HTTP chatter and time on
/// the target. Defaulting below the ceiling (e.g. `1` or `2`) would leave
/// headroom to "turn up" later, but a NeedsProof → Prover confirmation is
/// meant to settle injectability, not leave a false-negative gap because we
/// under-tested a parameter we already decided was worth an active scan.
/// Callers constructing [`SqlmapScanConfig`] directly may still pick
/// `1..=2` for experiments; [`prove_sql_injection`] always uses this
/// constant so production confirmation is consistent.
pub const SQLMAP_PROVE_LEVEL: u8 = SQLMAP_MAX_LEVEL;

/// Default pause between `/scan/{id}/status` polls.
///
/// With [`DEFAULT_MAX_POLL_ATTEMPTS`], the client-side wait is bounded at
/// `2s × 180 ≈ 6 minutes` — enough for a typical `risk=1` / `level=3`
/// confirmation without polling forever.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Default ceiling on status-poll attempts (Prompt C4: do not poll forever).
///
/// Paired with [`DEFAULT_POLL_INTERVAL`] → ~6 minutes wall-clock. Live
/// fixture E2E may raise this further for slow sqlmapapi runs.
pub const DEFAULT_MAX_POLL_ATTEMPTS: u32 = 180;

/// sqlmapapi connection settings (fixture: host port 8776 + basic auth).
#[derive(Debug, Clone)]
pub struct SqlmapApiConfig {
    pub base_url: String,
    pub username: String,
    pub password: String,
    /// Sleep between status polls. See [`DEFAULT_POLL_INTERVAL`].
    pub poll_interval: Duration,
    /// Hard ceiling on status polls. See [`DEFAULT_MAX_POLL_ATTEMPTS`].
    /// When exhausted, Colonia stops the server-side task then refuses.
    pub max_poll_attempts: u32,
}

impl SqlmapApiConfig {
    /// Defaults suitable for the local `sqlmap-api-host` fixture.
    pub fn local_fixture(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            base_url: "http://127.0.0.1:8776".to_string(),
            username: username.into(),
            password: password.into(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_poll_attempts: DEFAULT_MAX_POLL_ATTEMPTS,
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
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_poll_attempts: DEFAULT_MAX_POLL_ATTEMPTS,
        })
    }

    /// Refuses a `base_url` that would send the basic-auth credentials in
    /// clear text across a network.
    ///
    /// `https://` is accepted for any host. Plain `http://` is accepted only
    /// for a loopback address (`localhost`, `127.0.0.0/8`, `::1`), where the
    /// traffic never leaves the machine; anything else is refused before a
    /// request is made, and so is any other scheme or an unparsable URL. The
    /// check is on the parsed host, not on the text, so
    /// `http://127.0.0.1.evil.test` and `http://localhost@evil.test` are
    /// judged by where they really point, and `http://127.1` by the address
    /// it normalizes to.
    pub fn ensure_credentials_not_sent_in_clear(&self) -> Result<()> {
        let url = reqwest::Url::parse(&self.base_url).with_context(|| {
            format!("sqlmapapi base URL {:?} is not a valid URL", self.base_url)
        })?;
        match url.scheme() {
            "https" => Ok(()),
            "http" => {
                let host = url.host_str().unwrap_or_default();
                // `host_str` keeps the brackets of an IPv6 literal.
                let bare = host.trim_start_matches('[').trim_end_matches(']');
                let loopback = bare.eq_ignore_ascii_case("localhost")
                    || bare
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback());
                if loopback {
                    Ok(())
                } else {
                    bail!(
                        "refusing to send sqlmapapi credentials in clear text over http:// to \
                         {host:?}, which is not a loopback address. Use an https:// base URL, or \
                         reach the API through an SSH tunnel or a local port."
                    )
                }
            }
            other => bail!("sqlmapapi base URL must be http or https, got scheme {other:?}"),
        }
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
    // Defense in depth against evidence.extra.target_url diverging from the
    // finding target that was just scope-checked: the URL authority must
    // *equal* that host (not merely also be in-scope under a broad token).
    assert_target_url_host_matches_finding_target(host, &target_url)
        .context("sqlmap prove: target_url host must match finding target")?;
    // Independently: that same URL authority must still be in-scope.
    let url_host = url_authority_host(&target_url)?;
    assert_in_scope(token, &url_host).context("sqlmap prove: target_url host assert_in_scope")?;

    let config = SqlmapScanConfig::new(target_url, parameter, SQLMAP_MAX_RISK, SQLMAP_PROVE_LEVEL)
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

/// Refuses the scan unless **every** address the target name resolves to is
/// permitted by `policy`.
///
/// sqlmap resolves the target itself, inside its own process, so Colonia's
/// address policy cannot be applied to the connection sqlmap makes (every
/// other client in the workspace resolves through
/// [`colonia_common::guarded_net`]). This is the strongest control available
/// from here: resolve the name now and refuse unless all of its addresses are
/// allowed, because sqlmap may pick any of them. It is weaker than the guarded
/// resolver in one way that stays open: a name whose answer changes between
/// this lookup and sqlmap's own (DNS rebinding) is not caught. Run sqlmapapi
/// in a network that cannot reach internal ranges if that matters.
async fn ensure_target_addresses_permitted(policy: AddressPolicy, target_url: &str) -> Result<()> {
    let url = reqwest::Url::parse(target_url)
        .with_context(|| format!("target URL {target_url:?} is not a valid URL"))?;
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("target URL {target_url:?} has no host"))?;
    let port = url.port_or_known_default().unwrap_or(80);
    let lookup = tokio::net::lookup_host((host, port))
        .await
        .map(|addrs| addrs.map(|addr| addr.ip()).collect::<Vec<_>>());
    require_all_permitted(policy, host, lookup)
}

/// The decision half of [`ensure_target_addresses_permitted`], without DNS.
///
/// A name this machine cannot resolve is refused under the default policy
/// (nothing can be verified). When the operator has opted in with
/// `--allow-private-targets` it is passed through with a warning, because
/// sqlmapapi may run in another network where the name is a container or
/// service name that only resolves there (the compose fixtures work this way),
/// and the policy cannot see an address it cannot resolve.
fn require_all_permitted(
    policy: AddressPolicy,
    host: &str,
    lookup: std::io::Result<Vec<std::net::IpAddr>>,
) -> Result<()> {
    let resolved = match lookup {
        Ok(resolved) => resolved,
        Err(err) if policy == AddressPolicy::AllowPrivate => {
            tracing::warn!(
                host,
                error = %err,
                "address policy cannot check {host}: it does not resolve here; sqlmapapi will \
                 resolve it in its own network"
            );
            return Ok(());
        }
        Err(err) => {
            return Err(anyhow::Error::new(err)).with_context(|| {
                format!("could not resolve {host} to verify the address policy; refusing to scan")
            });
        }
    };
    if resolved.is_empty() {
        bail!("{host} resolved to no addresses; refusing to scan");
    }
    let (_, refused) = policy.partition(resolved.iter().copied());
    if let Some(first) = refused.into_iter().next() {
        return Err(anyhow::Error::new(first)).with_context(|| {
            format!(
                "{host} resolves to an address the policy refuses; sqlmap resolves the target \
                 on its own and could connect to it"
            )
        });
    }
    Ok(())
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

    // Re-check: config URL authority equals the finding target we scoped,
    // then that that authority is still in-scope. Equality is the gap that
    // a second assert_in_scope alone does not close (a multi-host token
    // could authorize both the finding target and a different URL host).
    assert_target_url_host_matches_finding_target(target_host, config.target_url())
        .context("run_sqlmap_scan: target_url host must match finding target")?;
    let url_host = url_authority_host(config.target_url())?;
    assert_in_scope(token, &url_host)
        .context("run_sqlmap_scan: config target_url host assert_in_scope")?;

    api.ensure_credentials_not_sent_in_clear()
        .context("run_sqlmap_scan: sqlmapapi transport")?;

    ensure_target_addresses_permitted(token.address_policy(), config.target_url())
        .await
        .context("run_sqlmap_scan: address policy")?;

    let task_id = sqlmap_create_task(http, api)
        .await
        .with_context(|| format!("{SQLMAP_UNREACHABLE_PREFIX} creating sqlmap task"))?;

    sqlmap_start_scan(http, api, &task_id, config)
        .await
        .with_context(|| format!("{SQLMAP_UNREACHABLE_PREFIX} starting sqlmap scan"))?;

    // If the client-side wait gives up for ANY reason (loop exhaustion,
    // unexpected/malformed status mid-loop, HTTP/JSON failure on status),
    // stop the server-side engine before returning unreachable — otherwise
    // sqlmap keeps probing the target unsupervised after Colonia moves on.
    // Both bail points inside `sqlmap_poll_until_terminated` surface as Err
    // here, so cleanup is not limited to attempt exhaustion alone.
    if let Err(err) = sqlmap_poll_until_terminated(http, api, &task_id).await {
        match sqlmap_stop_scan(http, api, &task_id).await {
            Ok(()) => {
                return Err(err)
                    .context(format!("{SQLMAP_UNREACHABLE_PREFIX} polling sqlmap status"));
            }
            Err(stop_err) => {
                // stop_err already carried a tracing::error!; keep returning
                // unreachable (never hang / never Ok) and surface the
                // unconfirmed-stop marker in the error chain for operators
                // and tests.
                return Err(err)
                    .context(stop_err.to_string())
                    .context(format!("{SQLMAP_UNREACHABLE_PREFIX} polling sqlmap status"));
            }
        }
    }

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

/// Normalize a host/authority the same way scope matching does: ASCII
/// lowercase, strip a single trailing DNS root dot.
fn normalize_host_authority(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Refuse when `evidence.extra.target_url`'s authority does not equal the
/// finding target that was already `assert_in_scope`'d.
///
/// This is **not** a second `assert_in_scope` — it closes the gap where a
/// token covering multiple hosts would let `finding.target=good` pass scope
/// while `target_url=http://also-in-scope-evil/...` pointed sqlmap elsewhere.
fn assert_target_url_host_matches_finding_target(
    finding_target: &str,
    target_url: &str,
) -> Result<()> {
    let url_host = url_authority_host(target_url)?;
    let left = normalize_host_authority(finding_target);
    let right = normalize_host_authority(&url_host);
    if left != right {
        bail!(
            "sqlmap target_url host {url_host:?} does not match finding target {finding_target:?} \
             (refusing to hand a divergent URL to an active exploitation tool)"
        );
    }
    Ok(())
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
    let body: Value = http_body::read_json(resp, MAX_TARGET_BODY_BYTES)
        .await
        .context("decoding /task/new JSON")?;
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
    let body = scan_start_body(config);
    let resp = http
        .post(&url)
        .basic_auth(&api.username, Some(&api.password))
        .json(&body)
        .send()
        .await
        .context("POST /scan/.../start")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = http_body::read_text(resp, MAX_TARGET_BODY_BYTES)
            .await
            .unwrap_or_default();
        bail!("POST /scan/.../start returned HTTP {status}: {text}");
    }
    let body: Value = http_body::read_json(resp, MAX_TARGET_BODY_BYTES)
        .await
        .context("decoding /scan/.../start JSON")?;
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
    // Bounded loop (Prompt C4): attempt count × poll_interval is the
    // hard client-side wait. Defaults: 180 × 2s ≈ 6 minutes.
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
        let body: Value = http_body::read_json(resp, MAX_TARGET_BODY_BYTES)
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
        "sqlmap task {task_id} did not reach terminated within {} attempts \
         (poll_interval={:?}; ~{:?} wall-clock bound)",
        api.max_poll_attempts,
        api.poll_interval,
        api.poll_interval * api.max_poll_attempts,
    )
}

/// The JSON body for `POST /scan/{taskid}/start`.
///
/// Only the pre-scoped URL + single parameter, plus structural risk/level and
/// batch. Never widen the attack surface here.
///
/// `ignoreRedirects` is load-bearing for scope: `batch` makes sqlmap answer
/// its "follow this redirect?" prompt with the default (yes), and sqlmap's
/// HTTP stack is outside Colonia's own scoped client, so without it an
/// in-scope host answering `302 Location: http://elsewhere/` would make sqlmap
/// run active injection tests against `elsewhere`, a host the `ScopeToken`
/// never covered. With it, sqlmap never leaves the URL that was scope-checked.
fn scan_start_body(config: &SqlmapScanConfig) -> Value {
    json!({
        "url": config.target_url(),
        "testParameter": config.parameter(),
        "risk": config.risk(),
        "level": config.level(),
        "batch": true,
        "ignoreRedirects": true,
    })
}

/// Ask sqlmapapi to stop a running scan (`GET /scan/{taskid}/stop`).
///
/// If stop fails (network / non-200 / transport error), fall back to
/// `GET /scan/{taskid}/kill`. Used on every client-side poll give-up so the
/// target is not left under unsupervised active probing.
///
/// Worst case — both stop and kill fail: emits [`SQLMAP_STOP_UNCONFIRMED_PREFIX`]
/// via `tracing::error!` and returns `Err` carrying the same marker. Callers
/// must still return the original unreachable refusal (never Ok / never hang).
async fn sqlmap_stop_scan(http: &Client, api: &SqlmapApiConfig, task_id: &str) -> Result<()> {
    match sqlmap_control_scan(http, api, task_id, "stop").await {
        Ok(()) => Ok(()),
        Err(stop_err) => match sqlmap_control_scan(http, api, task_id, "kill").await {
            Ok(()) => Ok(()),
            Err(kill_err) => {
                tracing::error!(
                    task_id = %task_id,
                    stop_error = %stop_err,
                    kill_error = %kill_err,
                    "{SQLMAP_STOP_UNCONFIRMED_PREFIX} sqlmap task {task_id} may still be \
                     running unsupervised against the target; neither /stop nor /kill \
                     could be confirmed"
                );
                Err(anyhow::anyhow!(
                    "{SQLMAP_STOP_UNCONFIRMED_PREFIX} sqlmap task {task_id} may still be \
                     running unsupervised against the target; neither /stop nor /kill \
                     could be confirmed (stop failed: {stop_err:#}; kill failed: {kill_err:#})"
                ))
            }
        },
    }
}

async fn sqlmap_control_scan(
    http: &Client,
    api: &SqlmapApiConfig,
    task_id: &str,
    action: &str,
) -> Result<()> {
    let url = format!(
        "{}/scan/{task_id}/{action}",
        api.base_url.trim_end_matches('/')
    );
    let resp = http
        .get(&url)
        .basic_auth(&api.username, Some(&api.password))
        .send()
        .await
        .with_context(|| format!("GET /scan/.../{action}"))?;
    if !resp.status().is_success() {
        bail!("GET /scan/.../{action} returned HTTP {}", resp.status());
    }
    let body: Value = http_body::read_json(resp, MAX_TARGET_BODY_BYTES)
        .await
        .with_context(|| format!("decoding /scan/.../{action} JSON"))?;
    // sqlmapapi returns success:false for already-terminated / unknown tasks;
    // that still means the engine is not running — treat as OK for give-up.
    if body.get("success") == Some(&json!(false)) {
        tracing::warn!(
            task_id,
            action,
            body = %body,
            "sqlmap {action} reported success=false (task may already be stopped)"
        );
    }
    Ok(())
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
    let body: Value = http_body::read_json(resp, MAX_TARGET_BODY_BYTES)
        .await
        .context("decoding /scan/.../data JSON")?;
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
///
/// **sqlmap 1.10 shape note:** the pinned fixture API often returns
/// `value` as a *string* (Python-repr of the techniques list), not a JSON
/// array. Newer docs show a native array. Both must count as injectable.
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
            if !techniques_value_is_non_empty(value) {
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

fn techniques_value_is_non_empty(value: &Value) -> bool {
    match value {
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::String(s) => {
            let t = s.trim();
            !t.is_empty() && t != "[]" && t != "{}" && t != "None" && t != "null"
        }
        _ => false,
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
    if let Some(s) = value.as_str() {
        return extract_python_or_json_field(s, "dbms");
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
                    if let Some(title) = tech.get("title").and_then(|v| v.as_str()) {
                        return Some(title.to_string());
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
    if let Some(s) = value.as_str() {
        // sqlmap 1.10 string payload: prefer the human title field.
        return extract_python_or_json_field(s, "title")
            .or_else(|| extract_python_or_json_field(s, "technique"));
    }
    None
}

/// Pull a simple `'key': 'value'` / `"key": "value"` pair out of a
/// Python-repr or JSON fragment (sqlmap 1.10 `/data` string values).
fn extract_python_or_json_field(haystack: &str, key: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let pattern = format!("{quote}{key}{quote}");
        let Some(idx) = haystack.find(&pattern) else {
            continue;
        };
        let after_key = &haystack[idx + pattern.len()..];
        let Some(colon) = after_key.find(':') else {
            continue;
        };
        let after_colon = after_key[colon + 1..].trim_start();
        let delim = after_colon.chars().next()?;
        if delim != '\'' && delim != '"' {
            continue;
        }
        let rest = &after_colon[1..];
        let end = rest.find(delim)?;
        let val = &rest[..end];
        if !val.is_empty() {
            return Some(val.to_string());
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

    #[test]
    fn scan_start_body_never_lets_sqlmap_follow_redirects_and_adds_nothing_else() {
        let config = SqlmapScanConfig::new("http://app.example.com/search?q=1", "q", 1, 3).unwrap();
        let body = scan_start_body(&config);

        assert_eq!(
            body["ignoreRedirects"],
            json!(true),
            "sqlmap must never follow a redirect off the scope-checked URL"
        );
        // The attack surface stays exactly this set of keys.
        let mut keys: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "batch",
                "ignoreRedirects",
                "level",
                "risk",
                "testParameter",
                "url"
            ]
        );
    }
    use colonia_common::finding::{Evidence, Finding, Severity};
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::{Duration as TimeDuration, Timestamp};
    use colonia_common::validator_contract::Confidence;
    use serde_json::json;
    use uuid::Uuid;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Opts in to the relaxed address policy: these tests talk to loopback mock
    // servers and fixtures. The default policy is tested in `colonia_common`.
    fn token_for(domains: Vec<&str>, active: bool) -> ScopeToken {
        let signing_key = generate_dev_keypair();
        let issued_at = Timestamp::now();
        let expires_at = issued_at + TimeDuration::hours(1);
        ScopeToken::sign_new_with_active_exploitation(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            active,
            &signing_key,
        )
        .with_address_policy(colonia_common::net_policy::AddressPolicy::AllowPrivate)
    }

    fn sqli_candidate(host: &str, target_url: &str, parameter: &str) -> Candidate {
        Candidate {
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

    #[test]
    fn parse_sqlmap_1_10_string_techniques_value_is_injectable() {
        // Exact shape observed from the pinned sqlmap 1.10 fixture API:
        // TECHNIQUES `value` is a Python-repr *string*, not a JSON array.
        let raw = json!({
            "success": true,
            "data": [
                {
                    "status": 1,
                    "type": 0,
                    "value": "{'url': 'http://ssti-vulnerable-host:8080/product', 'query': 'id=1', 'data': None}"
                },
                {
                    "status": 1,
                    "type": 1,
                    "value": "[{'place': 'GET', 'parameter': 'id', 'dbms': 'SQLite', 'data': {1: {'title': 'AND boolean-based blind - WHERE or HAVING clause'}}}]"
                }
            ],
            "error": []
        });
        let parsed = parse_sqlmap_data(raw);
        assert!(
            parsed.injectable,
            "sqlmap 1.10 string TECHNIQUES value must count as injectable"
        );
        assert_eq!(parsed.dbms.as_deref(), Some("SQLite"));
        assert!(
            parsed
                .technique
                .as_deref()
                .is_some_and(|t| t.contains("boolean-based blind")),
            "expected technique title from string payload, got {:?}",
            parsed.technique
        );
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
    async fn poll_timeout_stops_server_side_sqlmap_task() {
        // Prompt C4 + review gap: when the client-side poll bound is hit,
        // Colonia must GET /scan/{id}/stop so sqlmap does not keep probing.
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/task/new"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "taskid": "task-slow"
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/scan/.+/start$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "engineid": 9
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/status$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "status": "running"
            })))
            .expect(2) // max_poll_attempts below
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/stop$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/kill$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true
            })))
            .expect(0) // stop succeeded — kill must not be needed
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/data$"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;

        let host = "localhost:8088";
        let token = token_for(vec![host, "localhost"], true);
        let http = Client::new();
        let mut api = api_for(&mock);
        api.max_poll_attempts = 2;
        api.poll_interval = Duration::from_millis(1);
        let config =
            SqlmapScanConfig::new(format!("http://{host}/product?id=1"), "id", 1, 3).unwrap();

        let err = run_sqlmap_scan(&token, host, &config, &http, &api)
            .await
            .expect_err("poll bound must give up");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(SQLMAP_UNREACHABLE_PREFIX),
            "timeout must surface as unreachable, got: {msg}"
        );
        assert!(
            msg.contains("did not reach terminated"),
            "timeout reason must name the poll bound, got: {msg}"
        );
        // MockServer drop asserts stop was called exactly once.
    }

    #[tokio::test]
    async fn poll_timeout_stop_and_kill_both_fail_still_returns_unreachable() {
        // Worst case: client give-up, then both /stop and /kill fail.
        // Must still return unreachable (no hang / no Ok / no panic) and
        // surface SQLMAP_STOP_UNCONFIRMED_PREFIX (the loud operator path).
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/task/new"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "taskid": "task-orphan"
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/scan/.+/start$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "engineid": 11
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/status$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "status": "running"
            })))
            .expect(2)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/stop$"))
            .respond_with(ResponseTemplate::new(500).set_body_string("stop down"))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/kill$"))
            .respond_with(ResponseTemplate::new(500).set_body_string("kill down"))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/data$"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;

        let host = "localhost:8088";
        let token = token_for(vec![host, "localhost"], true);
        let http = Client::new();
        let mut api = api_for(&mock);
        api.max_poll_attempts = 2;
        api.poll_interval = Duration::from_millis(1);
        let config =
            SqlmapScanConfig::new(format!("http://{host}/product?id=1"), "id", 1, 3).unwrap();

        let err = run_sqlmap_scan(&token, host, &config, &http, &api)
            .await
            .expect_err("double stop/kill failure must still refuse, not Ok");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(SQLMAP_UNREACHABLE_PREFIX),
            "must remain an unreachable refusal, got: {msg}"
        );
        assert!(
            msg.contains("did not reach terminated"),
            "original poll-bound reason must be preserved, got: {msg}"
        );
        assert!(
            msg.contains(SQLMAP_STOP_UNCONFIRMED_PREFIX),
            "loud unconfirmed-stop marker must be in the error chain, got: {msg}"
        );
        assert!(
            msg.contains("may still be running unsupervised"),
            "operator text must say the task may still be probing, got: {msg}"
        );
        assert!(
            !msg.contains(SQLMAP_NOT_INJECTABLE_PREFIX),
            "must not look like a clean not-injectable, got: {msg}"
        );
    }

    #[tokio::test]
    async fn unexpected_status_also_stops_server_side_sqlmap_task() {
        // Mid-loop "else bail" on malformed/unexpected status is the other
        // give-up path — cleanup must run there too, not only on exhaustion.
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/task/new"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "taskid": "task-weird"
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/scan/.+/start$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "engineid": 12
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/status$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "status": "exploded"
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/stop$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true
            })))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/scan/.+/data$"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;

        let host = "localhost:8088";
        let token = token_for(vec![host, "localhost"], true);
        let http = Client::new();
        let mut api = api_for(&mock);
        api.max_poll_attempts = 5;
        api.poll_interval = Duration::from_millis(1);
        let config =
            SqlmapScanConfig::new(format!("http://{host}/product?id=1"), "id", 1, 3).unwrap();

        let err = run_sqlmap_scan(&token, host, &config, &http, &api)
            .await
            .expect_err("unexpected status must give up");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(SQLMAP_UNREACHABLE_PREFIX),
            "must surface as unreachable, got: {msg}"
        );
        assert!(
            msg.contains("unexpected sqlmap status"),
            "must name the malformed-status bail, got: {msg}"
        );
        // MockServer drop asserts /stop was called.
    }

    #[tokio::test]
    async fn divergent_target_url_host_refuses_even_when_both_hosts_in_scope() {
        // Second assert_in_scope alone is not enough: a multi-host token
        // could authorize finding.target=good AND target_url=evil.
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

        let token = token_for(vec!["good.example.com", "evil.example.com"], true);
        let http = Client::new();
        let api = api_for(&mock);
        let config =
            SqlmapScanConfig::new("http://evil.example.com/product?id=1", "id", 1, 3).unwrap();

        let err = run_sqlmap_scan(&token, "good.example.com", &config, &http, &api)
            .await
            .expect_err("divergent URL host must refuse before any sqlmap call");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("does not match finding target"),
            "must refuse on URL/finding host mismatch, got: {msg}"
        );
    }

    #[tokio::test]
    async fn prove_refuses_when_evidence_target_url_host_diverges_from_finding_target() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;

        let finding_host = "good.example.com";
        let token = token_for(vec![finding_host, "evil.example.com"], true);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let api = api_for(&mock);
        // finding.target is good; evidence.extra.target_url points at evil.
        let candidate = sqli_candidate(finding_host, "http://evil.example.com/product?id=1", "id");

        let err = prove_sql_injection(&token, &candidate, &http, &signing_key, &api)
            .await
            .expect_err("outer gate must catch divergent URL host");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("does not match finding target"),
            "must refuse on URL/finding host mismatch, got: {msg}"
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

    fn api_at(base_url: &str) -> SqlmapApiConfig {
        SqlmapApiConfig {
            base_url: base_url.to_string(),
            username: "u".into(),
            password: "p".into(),
            poll_interval: Duration::from_millis(10),
            max_poll_attempts: 1,
        }
    }

    #[test]
    fn credentials_go_in_clear_only_to_a_loopback_address() {
        for ok in [
            "http://127.0.0.1:8776",
            "http://127.1:8776",
            "http://127.255.255.254:8776/",
            "http://localhost:8776",
            "http://LOCALHOST:8776",
            "http://[::1]:8776",
            "https://sqlmap.internal.example.com:8776",
            "https://203.0.113.5:8776",
        ] {
            api_at(ok)
                .ensure_credentials_not_sent_in_clear()
                .unwrap_or_else(|e| panic!("{ok} must be accepted: {e:#}"));
        }
        for refused in [
            "http://203.0.113.5:8776",
            "http://sqlmap.internal.example.com:8776",
            "http://10.0.0.7:8776",
            "http://[2001:db8::1]:8776",
            // Looks like loopback in the text, points elsewhere.
            "http://127.0.0.1.evil.test:8776",
            "http://localhost.evil.test:8776",
            "http://localhost@evil.test:8776",
            "http://127.0.0.1@evil.test:8776",
            // Not an http(s) URL at all.
            "ftp://127.0.0.1:8776",
            "127.0.0.1:8776",
            "",
        ] {
            assert!(
                api_at(refused)
                    .ensure_credentials_not_sent_in_clear()
                    .is_err(),
                "{refused:?} must be refused"
            );
        }
    }

    #[tokio::test]
    async fn a_scan_will_not_send_credentials_in_clear_to_a_remote_sqlmapapi() {
        let host = "localhost:8088";
        let token = token_for(vec![host], true);
        let http = Client::new();
        // TEST-NET-3: if the guard were missing the scan would try to connect
        // and fail as "unreachable" instead of refusing up front.
        let api = api_at("http://203.0.113.5:8776");
        let config =
            SqlmapScanConfig::new(format!("http://{host}/product?id=1"), "id", 1, 3).unwrap();

        let err = run_sqlmap_scan(&token, host, &config, &http, &api)
            .await
            .expect_err("a remote http sqlmapapi must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("clear text"), "wrong refusal: {msg}");
        assert!(
            !msg.contains(SQLMAP_UNREACHABLE_PREFIX),
            "it must refuse before trying to connect: {msg}"
        );
    }

    #[test]
    fn every_resolved_address_must_be_permitted_because_sqlmap_may_pick_any() {
        use std::net::{IpAddr, Ipv4Addr};
        let public = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let private = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

        let ok = |ips: &[IpAddr]| Ok(ips.to_vec());

        assert!(require_all_permitted(AddressPolicy::PublicOnly, "t.test", ok(&[public])).is_ok());
        // One public address does not excuse an internal one next to it.
        let err =
            require_all_permitted(AddressPolicy::PublicOnly, "t.test", ok(&[public, private]))
                .expect_err("a private address among the answers must refuse the scan");
        assert!(format!("{err:#}").contains("address policy"), "{err:#}");

        assert!(
            require_all_permitted(
                AddressPolicy::AllowPrivate,
                "t.test",
                ok(&[public, private])
            )
            .is_ok()
        );
        // Metadata is refused even when the operator allowed private ranges.
        assert!(
            require_all_permitted(
                AddressPolicy::AllowPrivate,
                "t.test",
                ok(&[public, metadata])
            )
            .is_err()
        );
        assert!(require_all_permitted(AddressPolicy::PublicOnly, "t.test", ok(&[])).is_err());
    }

    #[test]
    fn a_name_that_does_not_resolve_here_is_refused_unless_the_operator_opted_in() {
        let nxdomain = || {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such host",
            ))
        };
        // Default policy: nothing can be verified, so nothing is scanned.
        let err = require_all_permitted(AddressPolicy::PublicOnly, "svc.internal", nxdomain())
            .expect_err("unverifiable target must be refused");
        assert!(format!("{err:#}").contains("refusing to scan"), "{err:#}");
        // Opt-in: a container-internal name (the compose fixtures) goes through.
        assert!(
            require_all_permitted(AddressPolicy::AllowPrivate, "svc.internal", nxdomain()).is_ok()
        );
    }

    #[tokio::test]
    async fn a_scan_of_a_name_that_resolves_to_loopback_is_refused_before_sqlmapapi_is_contacted() {
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let api_server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200))
            .mount(&api_server)
            .await;
        // `localhost` is in scope by name and resolves to loopback; the default
        // address policy must stop the scan before any sqlmapapi request.
        let host = "localhost:8088";
        let token = token_for(vec![host], true).with_address_policy(AddressPolicy::PublicOnly);
        let api = api_at(&api_server.uri());
        let config =
            SqlmapScanConfig::new(format!("http://{host}/product?id=1"), "id", 1, 3).unwrap();

        let err = run_sqlmap_scan(&token, host, &config, &Client::new(), &api)
            .await
            .expect_err("loopback target must be refused under the default policy");
        let msg = format!("{err:#}");
        assert!(msg.contains("address policy"), "wrong refusal: {msg}");
        assert!(
            !msg.contains(SQLMAP_UNREACHABLE_PREFIX),
            "it must refuse before contacting sqlmapapi: {msg}"
        );
        assert!(
            api_server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty(),
            "sqlmapapi must not have been contacted"
        );
    }

    #[test]
    fn sql_injection_skips_triage_other_needsproof_classes_do_not() {
        // Structural: the TriageEngine skip is SqlInjection-only.
        let sqli = sqli_candidate("localhost:8088", "http://localhost:8088/product?id=1", "id");
        assert!(sql_injection_skips_triage(&sqli));

        let mut xss = sqli.clone();
        xss.finding_draft.vuln_class = VulnClass::ReflectedXss;
        assert!(
            !sql_injection_skips_triage(&xss),
            "ReflectedXss NeedsProof must still hit TriageEngine"
        );

        let mut secret = sqli.clone();
        secret.finding_draft.vuln_class = VulnClass::ExposedSecretFile;
        assert!(
            !sql_injection_skips_triage(&secret),
            "ExposedSecretFile NeedsProof must still hit TriageEngine"
        );
    }

    /// Load sqlmapapi basic-auth from the real `fixtures/.env` produced by
    /// `fixtures/verify.sh` (same credentials the container uses).
    fn load_fixture_sqlmap_api() -> SqlmapApiConfig {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/.env");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|err| {
            panic!(
                "fixtures/.env missing at {path:?} ({err}); run fixtures/verify.sh or \
                 generate SQLMAP_API_USERNAME/PASSWORD there first"
            )
        });
        let mut username = None;
        let mut password = None;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("SQLMAP_API_USERNAME=") {
                username = Some(rest.to_string());
            } else if let Some(rest) = line.strip_prefix("SQLMAP_API_PASSWORD=") {
                password = Some(rest.to_string());
            }
        }
        let username = username.expect("SQLMAP_API_USERNAME in fixtures/.env");
        let password = password.expect("SQLMAP_API_PASSWORD in fixtures/.env");
        SqlmapApiConfig {
            base_url: "http://127.0.0.1:8776".to_string(),
            username,
            password,
            // level=3 thoroughness can take several minutes on the fixture.
            poll_interval: Duration::from_secs(2),
            max_poll_attempts: 240,
        }
    }

    /// Live end-to-end against the real sqlmapapi container (Prompt C1) and
    /// the real `/product` / `/product-safe` routes — production
    /// [`prove_sql_injection`] / [`run_sqlmap_scan`] HTTP client, not wiremock.
    ///
    /// Target URLs use the compose-network hostname so sqlmap (inside Docker)
    /// can reach the app; Colonia on the host talks to sqlmapapi on :8776.
    #[ignore = "requires fixture stack + sqlmapapi; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_sqlmapapi_product_injectable_and_product_safe_not_injectable() {
        let api = load_fixture_sqlmap_api();
        let http = Client::new();
        let signing_key = generate_dev_keypair();

        // Host authority as seen in the URL sqlmap will attack (in-network).
        let target_host = "ssti-vulnerable-host:8080";
        let token = token_for(vec![target_host, "ssti-vulnerable-host"], true);

        // --- injectable ---
        let vuln_url = format!("http://{target_host}/product?id=1");
        let vuln = sqli_candidate(target_host, &vuln_url, "id");
        let artifact = prove_sql_injection(&token, &vuln, &http, &signing_key, &api)
            .await
            .expect("real sqlmapapi must confirm /product?id= injectable");
        artifact
            .verify()
            .expect("signed injectable artifact must verify");
        assert_eq!(artifact.proof_kind, "raw-exchange");
        assert_eq!(artifact.finding.vuln_class, VulnClass::SqlInjection);
        let evidence = String::from_utf8_lossy(&artifact.proof_evidence);
        assert!(
            evidence.contains("\"injectable\":true") || evidence.contains("\"injectable\": true"),
            "evidence must record injectable=true from real sqlmap data, got: {evidence}"
        );

        // --- not injectable (clean refusal; still a real scan) ---
        let safe_url = format!("http://{target_host}/product-safe?id=1");
        let safe = sqli_candidate(target_host, &safe_url, "id");
        let err = prove_sql_injection(&token, &safe, &http, &signing_key, &api)
            .await
            .expect_err("real sqlmapapi must report /product-safe?id= not injectable");
        let msg = err.to_string();
        assert!(
            msg.contains(SQLMAP_NOT_INJECTABLE_PREFIX),
            "safe route must cleanly refuse with not-injectable prefix, got: {msg}"
        );
        assert!(
            !msg.contains(SQLMAP_UNREACHABLE_PREFIX),
            "completed not-injectable must not look like unreachable, got: {msg}"
        );
    }
}
