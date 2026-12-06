//! Certificate Transparency enumeration via [crt.sh](https://crt.sh).
//!
//! crt.sh is a free, public, unauthenticated search over CT logs, run as a
//! public good by its operators — not a paid API with a generous rate
//! limit. Everything in this module is written with that in mind: identify
//! ourselves via `User-Agent`, bound every request with a timeout, and back
//! off once (not in a retry loop) on `429 Too Many Requests`.
//!
//! This module does **not** perform any scope checking. It only turns "a
//! domain we're allowed to look at CT logs for" into "a list of candidate
//! hostnames" — every one of which the caller (`Recon`) must still run
//! through [`colonia_common::scope::assert_in_scope`] before ever resolving
//! it.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Context, Result};
use colonia_common::http_body::{self, MAX_SERVICE_BODY_BYTES};
use serde::Deserialize;

/// One entry in crt.sh's `?output=json` response. crt.sh's real response
/// includes several other fields (`id`, `issuer_name`, `not_before`,
/// `not_after`, ...) that recon has no use for; `serde` silently drops
/// anything not named here, so we don't declare them.
#[derive(Debug, Deserialize)]
struct CrtShEntry {
    /// The Subject Alternative Name(s) on the certificate. crt.sh packs
    /// *multiple* hostnames into this single string, separated by `\n`,
    /// for multi-SAN certificates — a single JSON entry is not necessarily
    /// a single hostname.
    name_value: String,
}

/// Tunables for a crt.sh query, so callers (and tests) can control timeout
/// and identification instead of both being hardcoded constants buried in
/// the request code.
#[derive(Debug, Clone)]
pub struct CrtShOptions {
    /// Bounds a single HTTP request (the initial attempt, and the one
    /// allowed retry-after-429). crt.sh can be slow under load; this is
    /// deliberately more generous than a typical API timeout.
    pub timeout: Duration,
    /// Sent as `User-Agent`, identifying this tool by name rather than
    /// posing as a browser. This is the polite-scraper norm for a free
    /// public service, and gives crt.sh's operators something concrete to
    /// rate-limit or block if colonia-recon ever misbehaves.
    pub user_agent: String,
}

impl Default for CrtShOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(15),
            user_agent: format!("colonia-recon/{}", env!("CARGO_PKG_VERSION")),
        }
    }
}

/// Queries crt.sh for every certificate naming a subdomain of `domain`
/// (`?q=%25.{domain}`), and returns the deduplicated, lowercased hostnames
/// found — filtered to only `domain` itself or an actual subdomain of it.
///
/// # Politeness
/// See [`CrtShOptions`] and the module docs: one request, one identified
/// `User-Agent`, one bounded retry on `429`, no tight retry loop.
///
/// # Not a scope check
/// This returns *candidates*, not authorized targets. The caller must still
/// check each one against a [`colonia_common::scope::ScopeToken`] before
/// resolving it — this function does not know about scope at all.
pub async fn enumerate_subdomains(
    http: &reqwest::Client,
    domain: &str,
    options: &CrtShOptions,
) -> Result<Vec<String>> {
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    let body = fetch_crtsh_body(http, &url, options, MAX_SERVICE_BODY_BYTES).await?;
    Ok(parse_and_filter_crtsh_response(&body, domain))
}

/// The actual network call, isolated from the parsing/filtering logic below
/// so that logic can be unit-tested without any HTTP mocking.
///
/// The body is untrusted input from a third party and is read through the
/// bounded reader: `max_body_bytes` is [`MAX_SERVICE_BODY_BYTES`] in
/// production (a large domain's CT listing really is that big) and a small
/// number in tests. Over the cap is an error, never a truncated list.
async fn fetch_crtsh_body(
    http: &reqwest::Client,
    url: &str,
    options: &CrtShOptions,
    max_body_bytes: usize,
) -> Result<String> {
    let response = http
        .get(url)
        .timeout(options.timeout)
        .header(reqwest::header::USER_AGENT, options.user_agent.as_str())
        .send()
        .await
        .context("crt.sh request failed")?;

    if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        // Exactly one bounded backoff-and-retry, honoring `Retry-After` if
        // crt.sh sent one. If it rate-limits us again, we surface the error
        // rather than hammering a free public service in a loop.
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or(Duration::from_secs(5));
        tracing::warn!(
            retry_after_secs = retry_after.as_secs(),
            "crt.sh rate-limited us (429); backing off once, not retrying in a loop"
        );
        tokio::time::sleep(retry_after).await;

        let retried = http
            .get(url)
            .timeout(options.timeout)
            .header(reqwest::header::USER_AGENT, options.user_agent.as_str())
            .send()
            .await
            .context("crt.sh request failed on retry after rate limit")?;
        let retried = retried
            .error_for_status()
            .context("crt.sh returned an error status on retry")?;
        return http_body::read_text(retried, max_body_bytes)
            .await
            .context("failed to read crt.sh response body on retry");
    }

    let response = response
        .error_for_status()
        .context("crt.sh returned an error status")?;
    http_body::read_text(response, max_body_bytes)
        .await
        .context("failed to read crt.sh response body")
}

/// Pure parsing/filtering logic, deliberately split out from the network
/// call above so it's unit-testable with a literal JSON string — no HTTP
/// mocking, no network, no flakiness. This is the whole point of
/// dependency-injecting the resolver elsewhere in this crate too: logic
/// should be testable without the network deciding whether the test passes.
fn parse_and_filter_crtsh_response(body: &str, domain: &str) -> Vec<String> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();

    let entries: Vec<CrtShEntry> = match serde_json::from_str(body) {
        Ok(entries) => entries,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "crt.sh response was not the expected JSON shape; treating as zero candidates"
            );
            return Vec::new();
        }
    };

    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for entry in entries {
        for raw_name in entry.name_value.split('\n') {
            let mut name = raw_name.trim().trim_end_matches('.').to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            // A `*.example.com` SAN describes a wildcard cert, not a
            // resolvable hostname on its own; treat it as evidence for the
            // base domain rather than a distinct candidate.
            if let Some(stripped) = name.strip_prefix("*.") {
                name = stripped.to_string();
            }

            let is_in_domain = name == domain || name.ends_with(&format!(".{domain}"));
            if !is_in_domain {
                continue;
            }

            if seen.insert(name.clone()) {
                candidates.push(name);
            }
        }
    }
    candidates.sort();
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dedupes_strips_wildcards_and_filters_by_domain() {
        let body = r#"[
            {"name_value": "www.example.com", "id": 1},
            {"name_value": "www.example.com\nmail.example.com", "id": 2},
            {"name_value": "*.example.com", "id": 3},
            {"name_value": "example.com", "id": 4},
            {"name_value": "totally-unrelated.org", "id": 5},
            {"name_value": "notexample.com", "id": 6}
        ]"#;

        let candidates = parse_and_filter_crtsh_response(body, "example.com");

        assert_eq!(
            candidates,
            vec![
                "example.com".to_string(),
                "mail.example.com".to_string(),
                "www.example.com".to_string(),
            ]
        );
    }

    /// crt.sh is a third party. A listing over the size cap is an error, not
    /// a silently shortened list of hostnames to scan.
    #[tokio::test]
    async fn a_listing_over_the_cap_is_an_error_not_a_shortened_list() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let listing = format!(r#"[{{"name_value": "{}.example.com"}}]"#, "a".repeat(5000));
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(listing.clone()))
            .mount(&server)
            .await;
        let http = reqwest::Client::new();
        let options = CrtShOptions::default();

        let err = fetch_crtsh_body(&http, &server.uri(), &options, 1000)
            .await
            .expect_err("a body over the cap must be refused");
        assert!(
            format!("{err:#}").contains("-byte cap"),
            "refused for the wrong reason: {err:#}"
        );

        let body = fetch_crtsh_body(&http, &server.uri(), &options, 10_000)
            .await
            .expect("the same body under a larger cap is accepted");
        assert_eq!(body, listing);
    }

    #[test]
    fn malformed_response_yields_zero_candidates_not_a_panic() {
        let candidates = parse_and_filter_crtsh_response("not json at all", "example.com");
        assert!(candidates.is_empty());
    }

    #[test]
    fn domain_matching_rejects_lookalike_suffixes() {
        // "evilexample.com" ends with the literal characters "example.com"
        // but is not a subdomain of it -- must not be treated as one.
        let body = r#"[{"name_value": "evilexample.com"}]"#;
        let candidates = parse_and_filter_crtsh_response(body, "example.com");
        assert!(candidates.is_empty());
    }
}
