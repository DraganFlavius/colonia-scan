//! `colonia-validator`: turns `colonia-recon` output into candidate
//! findings (`colonia_common::validator_contract::Candidate`).
//!
//! Independent checks live here. Each only produces a `Candidate` when it
//! has *directly* confirmed the issue, never from a single heuristic signal
//! alone. Milestone 1: takeover fingerprint confirmation and exposed-`.git`
//! detection. Milestone 2: [`response_hygiene`], [`known_paths`] (data-
//! driven path fingerprints — complementary to, and separate from,
//! [`check_exposed_git`]), [`dns_hygiene`] (SPF/DMARC via
//! `colonia_common::recon_contract::DnsResolve`), [`tls_health`]
//! (certificate expiry / trust + deprecated TLS versions via reqwest's
//! rustls `TlsInfo`), [`unauth_services`] (read-only Redis/Mongo/ES
//! probes — never write commands), Milestone 3 [`check_reflected_xss`]
//! (inert marker reflection with exact unescaped-angle-bracket confirmation),
//! and [`check_ssti`] (safe-arithmetic-only template evaluation confirmation),
//! [`check_sql_injection_candidates`] (structural live-parameter endpoints
//! only — injectability is Prover/sqlmap's job),
//! and [`check_version_fingerprint`] (Server: banner extraction + optional
//! live NVD CPE lookup with curated-table fallback — see `CONTRACT.md`).
//!
//! # Contract reminder
//! Every function here that touches the network takes
//! `&colonia_common::scope::ScopeToken` and calls
//! `colonia_common::scope::assert_in_scope` before doing any I/O. See
//! `crates/colonia-common/CONTRACT.md`.
//!
//! # A deviation from the literal requested signature, and why
//! `check_takeover` was specified as
//! `fn check_takeover(recon: &ReconResult, fingerprints: &[TakeoverFingerprint]) -> Option<Candidate>`
//! -- no `&ScopeToken`, no HTTP client. But this crate's own (pre-existing)
//! scaffolding doc comment already states the project's non-negotiable
//! rule: *"Any function added here that touches the network... MUST take
//! `&ScopeToken` as a mandatory first argument and call
//! `assert_in_scope` before doing any I/O."* `check_takeover` fetches a
//! live HTTP body to confirm its signature, so it **is** one of those
//! functions. Tests here (per this task's own instructions) construct
//! `ReconResult` fixtures directly, bypassing `colonia-recon`'s own
//! upstream scope check entirely -- if `check_takeover` trusted its caller
//! to have already checked scope, a hand-built (or maliciously crafted)
//! `ReconResult` could drive an unchecked HTTP request to an arbitrary
//! host. That is exactly the bypass `assert_in_scope`'s "mandatory first
//! argument" design exists to make impossible. So `check_takeover` below
//! takes `token: &ScopeToken` and `http: &reqwest::Client` as real
//! parameters, checks scope itself, and does not skip that check just
//! because an upstream caller (in the real pipeline) probably already did.

#![cfg_attr(test, allow(clippy::disallowed_methods))] // tests talk to local mock servers

mod dns_hygiene;
mod dotenv_secret;
mod fingerprints;
mod injection_params;
mod known_paths;
mod path_fingerprints;
mod reflected_xss;
pub mod response_hygiene;
pub mod scoped_client;
mod sql_injection;
mod ssti;
mod tls_health;
mod unauth_services;
mod version_fingerprint;

pub use dns_hygiene::{
    REASON_DMARC_POLICY_NONE, REASON_MISSING_DMARC, REASON_MISSING_SPF, REASON_SPF_PASS_ALL,
    check_dns_hygiene,
};
pub use fingerprints::DEFAULT_FINGERPRINTS;
pub use injection_params::percent_encode_query_component;
pub use known_paths::check_known_paths;
pub use path_fingerprints::{DEFAULT_PATH_FINGERPRINTS, PHPMYADMIN_BODY_SIGNATURE};
pub use reflected_xss::{
    check_reflected_xss, content_type_is_html, inert_xss_marker, unescaped_marker_reflected,
};
pub use response_hygiene::{
    CORS_PROBE_ORIGIN, OPEN_REDIRECT_PROBE_URL, check_cookie_flags, check_cors,
    check_open_redirect, check_response_hygiene, check_security_headers,
    cors_reflected_origin_with_credentials, open_redirect_probe_url,
};
pub use scoped_client::{MAX_REDIRECTS, scoped_client, scoped_redirect_policy};
pub use sql_injection::check_sql_injection_candidates;
pub use ssti::{
    check_ssti, evaluated_at_injection_point, unevaluated_marker_echoed, wrap_arithmetic_marker,
};
pub use tls_health::{
    EXPIRY_WARN_WITHIN_DAYS, ObservedTlsVersion, REASON_CERT_CHAIN_INVALID, REASON_CERT_EXPIRED,
    REASON_CERT_EXPIRES_SOON, REASON_CERT_SELF_SIGNED, REASON_TLS_DEPRECATED_PROTOCOL,
    TlsHandshakeObservation, check_tls_health, evaluate_tls_health, observe_tls_handshake,
};
pub use unauth_services::{ServiceKind, check_unauthenticated_service};
pub use version_fingerprint::{
    DEFAULT_NVD_CVE_API, ENV_NVD_API_KEY, KNOWN_VULNERABLE_VERSIONS, KnownVulnerableVersion,
    MatchedAdvisory, ParsedServerBanner, SOURCE_HARDCODED_KNOWN_CVES, SOURCE_NVD_API,
    VersionLookupCache, check_version_fingerprint, cpe_name_for_banner_product,
    parse_server_banner,
};

use std::sync::LazyLock;

use anyhow::Context;
use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::http_body::{self, MAX_TARGET_BODY_BYTES};
use colonia_common::recon_contract::ReconResult;
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::timestamp::Timestamp;
use colonia_common::validator_contract::{Candidate, Confidence, TakeoverFingerprint};
use regex::Regex;
use reqwest::StatusCode;
use uuid::Uuid;

/// Matches a real, unauthenticated `.git/HEAD` file's content: either a
/// symbolic ref pointer (`ref: refs/heads/main`) or a detached HEAD's raw
/// 40-hex-character SHA-1 object id. Deliberately narrow -- a generic error
/// page, an HTML 404 body, or an empty response body cannot accidentally
/// satisfy this, even if it happens to contain the word "git" somewhere.
static GIT_HEAD_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(ref: refs/|[0-9a-f]{40})").expect("pattern is a valid, static regex")
});

/// Checks whether `recon`'s CNAME chain matches a known takeover
/// fingerprint, **and** confirms it live by fetching `recon.host`'s HTTP
/// body and checking it against that fingerprint's signature.
///
/// # Never flags on the CNAME pattern alone
/// A CNAME suffix match only means "this host is configured to point at
/// provider X" -- completely normal, and true of every healthy subdomain
/// using that provider. It says nothing about whether the specific
/// resource was actually deprovisioned. This function only returns
/// `Some(_)` when the suffix match **and** a live body match both agree;
/// a suffix match alone always returns `None` (after the request is made
/// and doesn't confirm) or is never even requested (if no suffix matches
/// at all, or the host is out of scope).
///
/// Returns `None`, never an error, for: no fingerprint's `cname_suffix`
/// matching any host in the chain; `recon.host` being out of scope for
/// `token`; the live request failing; or the response not matching the
/// fingerprint. A failed or inconclusive live check is treated identically
/// to "not confirmed" -- never promoted to "so it's probably real anyway".
pub async fn check_takeover(
    token: &ScopeToken,
    recon: &ReconResult,
    fingerprints: &[TakeoverFingerprint],
    http: &reqwest::Client,
) -> Option<Candidate> {
    let fingerprint = recon.cname_chain.iter().find_map(|cname| {
        let normalized = cname.trim_end_matches('.').to_ascii_lowercase();
        fingerprints
            .iter()
            .find(|fp| normalized.ends_with(fp.cname_suffix))
    })?;

    if let Err(err) = assert_in_scope(token, &recon.host) {
        tracing::warn!(
            host = %recon.host,
            error = %err,
            "takeover candidate's host is out of scope; skipping without confirming live"
        );
        return None;
    }

    let url = format!("http://{}/", recon.host);
    let response = match http.get(&url).send().await {
        Ok(response) => response,
        Err(err) => {
            tracing::warn!(
                host = %recon.host,
                error = %err,
                "failed to fetch body to confirm takeover fingerprint; not flagging"
            );
            return None;
        }
    };

    let status_matches = fingerprint
        .http_status
        .is_none_or(|expected| response.status().as_u16() == expected);

    let body = match http_body::read_text(response, MAX_TARGET_BODY_BYTES).await {
        Ok(body) => body,
        Err(err) => {
            tracing::warn!(
                host = %recon.host,
                error = %err,
                "failed to read response body to confirm takeover fingerprint; not flagging"
            );
            return None;
        }
    };

    if !status_matches || !body.contains(fingerprint.body_signature) {
        return None;
    }

    Some(build_takeover_candidate(recon, fingerprint))
}

fn build_takeover_candidate(recon: &ReconResult, fingerprint: &TakeoverFingerprint) -> Candidate {
    let finding = Finding {
        id: Uuid::new_v4(),
        target: recon.host.clone(),
        vuln_class: VulnClass::SubdomainTakeover,
        severity: Severity::High,
        discovered_at: Timestamp::now(),
        evidence: Evidence {
            raw_request: None,
            raw_response: None,
            extra: serde_json::json!({
                "cname_chain": recon.cname_chain,
                "matched_service": fingerprint.service_name,
                "matched_cname_suffix": fingerprint.cname_suffix,
                "matched_body_signature": fingerprint.body_signature,
            }),
        },
    };

    Candidate {
        finding_draft: finding,
        // Both the CNAME suffix and the live body confirmed independently
        // (see the doc comment above) -- for Milestone 1 that's treated as
        // deterministic, not merely plausible.
        confidence: Confidence::Confirmed,
    }
}

/// Checks whether `host` has a real, unauthenticated `.git` directory
/// exposed over HTTP: `assert_in_scope` first, then `GET /.git/HEAD`. A
/// real exposure returns `200` with a body matching
/// `^(ref: refs/|[0-9a-f]{40})` -- specific enough that a generic error
/// page (even one that happens to mention "git") cannot satisfy it.
///
/// `/.git/config` is fetched as a **secondary, non-gating** signal:
/// whether it's also readable is recorded as corroborating evidence (it
/// matters to the Prover later), but its absence never turns a confirmed
/// `.git/HEAD` hit into a false negative -- some server configurations
/// serve one file but not the other, and `.git/HEAD` matching this pattern
/// is already unambiguous proof on its own.
///
/// This function does not enumerate or download anything beyond these two
/// files -- pulling the rest of the repository out of the exposed `.git`
/// directory is the Prover's job, not the Validator's.
pub async fn check_exposed_git(
    host: &str,
    http: &reqwest::Client,
    token: &ScopeToken,
) -> anyhow::Result<Option<Candidate>> {
    assert_in_scope(token, host)?;

    let head_url = format!("http://{host}/.git/HEAD");
    let head_response = http
        .get(&head_url)
        .send()
        .await
        .with_context(|| format!("GET {head_url} failed"))?;
    let head_status = head_response.status();
    let head_body = http_body::read_text(head_response, MAX_TARGET_BODY_BYTES)
        .await
        .with_context(|| format!("failed to read response body from {head_url}"))?;

    let head_confirms =
        head_status == StatusCode::OK && GIT_HEAD_PATTERN.is_match(head_body.trim());
    if !head_confirms {
        return Ok(None);
    }

    let git_config_also_readable = fetch_git_config_signal(host, http).await;

    let finding = Finding {
        id: Uuid::new_v4(),
        target: host.to_string(),
        vuln_class: VulnClass::ExposedGit,
        severity: Severity::Critical,
        discovered_at: Timestamp::now(),
        evidence: Evidence {
            raw_request: Some(format!("GET {head_url}")),
            raw_response: Some(head_body),
            extra: serde_json::json!({
                "git_config_also_readable": git_config_also_readable,
            }),
        },
    };

    Ok(Some(Candidate {
        finding_draft: finding,
        // .git/HEAD matching the pattern above is already deterministic
        // proof, independent of whether /.git/config also happens to be
        // readable -- see the doc comment above.
        confidence: Confidence::Confirmed,
    }))
}

/// Best-effort secondary signal: is `/.git/config` also readable and does
/// it look like a real git config (contains a `[core]` section)? Any
/// failure here (network error, non-200, unreadable body) is folded into
/// `false` rather than propagated -- this is corroborating evidence, not a
/// gate, so it must never abort or flip the primary `.git/HEAD` result.
async fn fetch_git_config_signal(host: &str, http: &reqwest::Client) -> bool {
    let config_url = format!("http://{host}/.git/config");
    match http.get(&config_url).send().await {
        Ok(response) if response.status() == StatusCode::OK => {
            http_body::read_text(response, MAX_TARGET_BODY_BYTES)
                .await
                .is_ok_and(|body| body.contains("[core]"))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::Duration;
    use std::net::IpAddr;
    use wiremock::matchers::{method, path};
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

    fn recon_for(host: &str, cname_chain: Vec<String>) -> ReconResult {
        ReconResult {
            host: host.to_string(),
            cname_chain,
            a_records: Vec::<IpAddr>::new(),
        }
    }

    // ---- check_exposed_git ----------------------------------------------

    #[tokio::test]
    async fn real_exposed_git_head_is_confirmed() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.git/HEAD"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ref: refs/heads/master\n"))
            .mount(&mock_server)
            .await;
        // No /.git/config mounted -- proves the secondary signal being
        // absent (a plain 404 from wiremock's default "no match" response)
        // does not turn a confirmed .git/HEAD hit into a false negative.

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = reqwest::Client::new();

        let candidate = check_exposed_git(&host, &http, &token)
            .await
            .expect("request should succeed")
            .expect("a real exposed .git/HEAD must be confirmed");

        assert_eq!(candidate.confidence, Confidence::Confirmed);
        assert_eq!(candidate.finding_draft.vuln_class, VulnClass::ExposedGit);
        assert_eq!(candidate.finding_draft.target, host);
        assert_eq!(
            candidate.finding_draft.evidence.extra["git_config_also_readable"],
            serde_json::json!(false)
        );
    }

    #[tokio::test]
    async fn plausible_but_wrong_git_mention_is_rejected() {
        // A custom 404 page that happens to contain the literal word "git"
        // somewhere in its body -- this must NOT be confused for a real
        // exposed .git/HEAD. Only ^(ref: refs/|[0-9a-f]{40}) counts.
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.git/HEAD"))
            .respond_with(ResponseTemplate::new(404).set_body_string(
                "<html><body>404 - the git repository you requested was not found</body></html>",
            ))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = reqwest::Client::new();

        let result = check_exposed_git(&host, &http, &token)
            .await
            .expect("request should succeed");

        assert!(
            result.is_none(),
            "a 404 page that merely mentions \"git\" must be rejected, not flagged"
        );
    }

    #[tokio::test]
    async fn exposed_git_out_of_scope_host_is_rejected_and_never_queried() {
        let mock_server = MockServer::start().await;
        // `.expect(0)` makes this mock self-enforcing: wiremock verifies
        // expectations when `mock_server` is dropped at the end of this
        // test and panics -- failing the test outright -- if it was
        // matched even once. This does not rely on us remembering to
        // check `received_requests()` afterwards; if check_exposed_git
        // queried this host at all, this mock would match (it's a
        // well-formed "confirmed" response) and the test fails on drop,
        // independent of the manual assertion below.
        Mock::given(method("GET"))
            .and(path("/.git/HEAD"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ref: refs/heads/master\n"))
            .expect(0)
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        // Token authorizes a completely different host.
        let token = token_for(vec!["totally-different.example.com"]);
        let http = reqwest::Client::new();

        let result = check_exposed_git(&host, &http, &token).await;
        assert!(
            result.is_err(),
            "an out-of-scope host must be rejected via assert_in_scope"
        );

        let received = mock_server
            .received_requests()
            .await
            .expect("mock server must support request recording");
        assert!(
            received.is_empty(),
            "an out-of-scope host must never be queried at all, got {} request(s)",
            received.len()
        );
    }

    // ---- check_takeover ---------------------------------------------------

    #[tokio::test]
    async fn cname_suffix_and_confirmed_body_together_flag_a_candidate() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_string("<html>There isn't a GitHub Pages site here.</html>"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = reqwest::Client::new();
        let recon = recon_for(&host, vec!["some-user.github.io".to_string()]);

        let candidate = check_takeover(&token, &recon, DEFAULT_FINGERPRINTS, &http)
            .await
            .expect("matching CNAME suffix + confirmed body must produce a candidate");

        assert_eq!(candidate.confidence, Confidence::Confirmed);
        assert_eq!(
            candidate.finding_draft.vuln_class,
            VulnClass::SubdomainTakeover
        );
        assert_eq!(candidate.finding_draft.target, host);
    }

    #[tokio::test]
    async fn cname_suffix_match_alone_without_body_confirmation_is_never_flagged() {
        // The CNAME chain matches GitHub Pages' suffix, but the live body
        // is a perfectly normal, live site -- not the "no site here" 404.
        // This is the load-bearing assertion for "never flag on the CNAME
        // pattern alone."
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<html>Welcome to my real site!</html>"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = reqwest::Client::new();
        let recon = recon_for(&host, vec!["some-user.github.io".to_string()]);

        let result = check_takeover(&token, &recon, DEFAULT_FINGERPRINTS, &http).await;

        assert!(
            result.is_none(),
            "a CNAME suffix match with an unconfirmed live body must never be flagged"
        );
    }

    #[tokio::test]
    async fn no_cname_suffix_match_never_makes_a_request() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = reqwest::Client::new();
        let recon = recon_for(
            &host,
            vec!["cdn.some-unrelated-provider.example".to_string()],
        );

        let result = check_takeover(&token, &recon, DEFAULT_FINGERPRINTS, &http).await;
        assert!(result.is_none());

        let received = mock_server
            .received_requests()
            .await
            .expect("mock server must support request recording");
        assert!(
            received.is_empty(),
            "no fingerprint matched, so no request should ever be made"
        );
    }

    #[tokio::test]
    async fn takeover_out_of_scope_host_is_never_queried() {
        let mock_server = MockServer::start().await;
        // `.expect(0)`: same self-enforcing guard as
        // `exposed_git_out_of_scope_host_is_rejected_and_never_queried`
        // above -- wiremock panics on drop if this ever matches, which it
        // would (it's a well-formed, signature-confirming response) if
        // check_takeover queried this host at all before the scope check.
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_string("<html>There isn't a GitHub Pages site here.</html>"),
            )
            .expect(0)
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        // Token authorizes a completely different host than the recon result.
        let token = token_for(vec!["totally-different.example.com"]);
        let http = reqwest::Client::new();
        let recon = recon_for(&host, vec!["some-user.github.io".to_string()]);

        let result = check_takeover(&token, &recon, DEFAULT_FINGERPRINTS, &http).await;
        assert!(
            result.is_none(),
            "an out-of-scope candidate must never be flagged"
        );

        let received = mock_server
            .received_requests()
            .await
            .expect("mock server must support request recording");
        assert!(
            received.is_empty(),
            "an out-of-scope candidate must never be queried at all, got {} request(s)",
            received.len()
        );
    }
}
