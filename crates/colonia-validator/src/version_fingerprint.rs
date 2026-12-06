//! Version-banner fingerprinting (Milestone 3).
//!
//! # What this module proves
//! A live HTTP response advertises a `Server:` product/version that matches
//! either a live [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities)
//! CPE query (when `NVD_API_KEY` is set) or a curated exact row in
//! [`KNOWN_VULNERABLE_VERSIONS`]. Evidence always carries the raw banner,
//! specific CVE ID(s), and the data-source label (`nvd-api` vs
//! `colonia-hardcoded-known-cves`) — never a vague "this version is old."
//!
//! # Lookup order
//! 1. Cache hit for `(product, version)` → return memoized result.
//! 2. If `NVD_API_KEY` is present → query NVD with a constructed CPE, pacing
//!    to the documented rate limit and backing off on HTTP 429. A **successful**
//!    NVD response (including zero CVEs) is authoritative — return it and do
//!    **not** consult the curated table.
//! 3. Otherwise (missing key, or NVD call failure: transport error, rejected
//!    key, exhausted 429 retries, non-success status, malformed body, or no
//!    CPE mapping for the product token) → fall back to
//!    [`KNOWN_VULNERABLE_VERSIONS`]. Never error out of the check solely
//!    because NVD failed.
//!
//! # Rate limits (NVD documented)
//! - With API key: 50 requests / rolling 30 s
//! - Without API key: 5 requests / rolling 30 s (we only call NVD when a key
//!   is present; the slower limit is still encoded for the limiter)
//!
//! # Caching
//! [`VersionLookupCache`] memoizes product+version → advisory matches for
//! the lifetime of one `colonia run`.

use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::http_body::{self, MAX_SERVICE_BODY_BYTES};
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::timestamp::Timestamp;
use colonia_common::validator_contract::{Candidate, Confidence};
use regex::Regex;
use reqwest::Client;
use uuid::Uuid;

/// Stable `evidence.extra.source` for the curated offline table.
pub const SOURCE_HARDCODED_KNOWN_CVES: &str = "colonia-hardcoded-known-cves";

/// Stable `evidence.extra.source` when the match came from a live NVD query.
pub const SOURCE_NVD_API: &str = "nvd-api";

/// Environment variable holding the NVD API key (never hardcoded / committed).
pub const ENV_NVD_API_KEY: &str = "NVD_API_KEY";

/// Production NVD CVE API 2.0 base URL (no query string).
pub const DEFAULT_NVD_CVE_API: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

const NVD_WINDOW: Duration = Duration::from_secs(30);
const NVD_MAX_WITH_KEY: usize = 50;
const NVD_MAX_WITHOUT_KEY: usize = 5;
const NVD_429_BACKOFF: Duration = Duration::from_secs(6);
const NVD_429_MAX_RETRIES: u32 = 2;

/// One curated exact product-token + version → real CVE mapping.
///
/// `product_token` is the token before `/` in a typical `Server:` banner
/// (`Apache`, `nginx`, …), compared case-insensitively. `version` is an
/// exact string match against the banner's version component — not a CPE
/// range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownVulnerableVersion {
    pub product_token: &'static str,
    pub version: &'static str,
    pub cve_ids: &'static [&'static str],
    pub advisory_urls: &'static [&'static str],
    pub severity: Severity,
    pub summary: &'static str,
}

/// Small starting table of well-known, independently verifiable CVEs.
/// Grow deliberately; do not pretend this alone is a live vulnerability feed.
pub const KNOWN_VULNERABLE_VERSIONS: &[KnownVulnerableVersion] = &[
    KnownVulnerableVersion {
        product_token: "Apache",
        version: "2.4.49",
        cve_ids: &["CVE-2021-41773"],
        advisory_urls: &[
            "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
            "https://httpd.apache.org/security/vulnerabilities_24.html",
        ],
        severity: Severity::Critical,
        summary: "Apache HTTP Server 2.4.49 path traversal / RCE (CVE-2021-41773)",
    },
    KnownVulnerableVersion {
        product_token: "Apache",
        version: "2.4.50",
        cve_ids: &["CVE-2021-42013"],
        advisory_urls: &[
            "https://nvd.nist.gov/vuln/detail/CVE-2021-42013",
            "https://httpd.apache.org/security/vulnerabilities_24.html",
        ],
        severity: Severity::Critical,
        summary: "Apache HTTP Server 2.4.50 incomplete fix for CVE-2021-41773 (CVE-2021-42013)",
    },
    KnownVulnerableVersion {
        product_token: "nginx",
        version: "1.3.9",
        cve_ids: &["CVE-2013-2028"],
        advisory_urls: &["https://nvd.nist.gov/vuln/detail/CVE-2013-2028"],
        severity: Severity::High,
        summary: "nginx 1.3.9–1.4.0 stack buffer overflow (curated exact-row seed: 1.3.9)",
    },
];

const _: () = assert!(!KNOWN_VULNERABLE_VERSIONS.is_empty());

/// Parsed `Server:` product / version components (banner kept raw separately).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedServerBanner {
    pub product: String,
    pub version: String,
}

/// One advisory hit returned by [`VersionLookupCache::lookup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedAdvisory {
    pub cve_ids: Vec<String>,
    pub advisory_urls: Vec<String>,
    pub severity: Severity,
    pub summary: String,
    pub source: String,
}

/// Rolling-window rate limiter for NVD (30 s window).
#[derive(Debug)]
struct NvdRateLimiter {
    stamps: VecDeque<Instant>,
    max_per_window: usize,
}

impl NvdRateLimiter {
    fn new(max_per_window: usize) -> Self {
        Self {
            stamps: VecDeque::new(),
            max_per_window,
        }
    }
}

/// Process-local memoization of product+version → advisory matches for one
/// `colonia run`. Optionally queries NVD when `NVD_API_KEY` is set.
pub struct VersionLookupCache {
    inner: Mutex<HashMap<(String, String), Vec<MatchedAdvisory>>>,
    /// Present only when a non-empty `NVD_API_KEY` was available at construction
    /// (or injected by tests). Never logged.
    api_key: Option<String>,
    /// Overridable for wiremock; production default is [`DEFAULT_NVD_CVE_API`].
    nvd_base_url: String,
    rate_limiter: Mutex<NvdRateLimiter>,
}

impl Default for VersionLookupCache {
    fn default() -> Self {
        Self::new()
    }
}

impl VersionLookupCache {
    /// Build a cache for one `colonia run`. Reads `NVD_API_KEY` from the
    /// environment (empty / unset → NVD disabled, hardcoded fallback only).
    pub fn new() -> Self {
        let api_key = std::env::var(ENV_NVD_API_KEY)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self::with_nvd_config(DEFAULT_NVD_CVE_API.to_string(), api_key)
    }

    /// Test / injection seam: fixed NVD base URL + optional API key.
    pub fn with_nvd_config(nvd_base_url: String, api_key: Option<String>) -> Self {
        let has_key = api_key.as_ref().is_some_and(|k| !k.is_empty());
        let max = if has_key {
            NVD_MAX_WITH_KEY
        } else {
            NVD_MAX_WITHOUT_KEY
        };
        Self {
            inner: Mutex::new(HashMap::new()),
            api_key: api_key.filter(|k| !k.is_empty()),
            nvd_base_url,
            rate_limiter: Mutex::new(NvdRateLimiter::new(max)),
        }
    }

    /// Lookup advisories for `product`/`version`. Prefer live NVD when a key
    /// is configured. A **successful** NVD response (including zero CVEs) is
    /// authoritative and is returned as-is — the curated table is **not**
    /// consulted afterward. The curated table is used only when NVD is not
    /// configured, or when the NVD call fails (network, rejected key, 429
    /// exhausted, non-success status, malformed body, no CPE mapping).
    /// Results are cached for the rest of this run.
    pub async fn lookup(
        &self,
        product: &str,
        version: &str,
        http: &Client,
    ) -> Vec<MatchedAdvisory> {
        let key = (product.to_ascii_lowercase(), version.to_string());
        {
            let guard = self.inner.lock().expect("version lookup cache lock");
            if let Some(cached) = guard.get(&key) {
                return cached.clone();
            }
        }

        let matches = self.resolve_uncached(product, version, http).await;

        let mut guard = self.inner.lock().expect("version lookup cache lock");
        guard.entry(key).or_insert_with(|| matches.clone());
        matches
    }

    async fn resolve_uncached(
        &self,
        product: &str,
        version: &str,
        http: &Client,
    ) -> Vec<MatchedAdvisory> {
        if let Some(key) = self.api_key.as_deref() {
            match self.query_nvd(product, version, key, http).await {
                Ok(hits) => {
                    // Success — including an empty vulnerability set — is the
                    // live answer. Do not second-guess with the stale table.
                    return hits;
                }
                Err(err) => {
                    tracing::warn!(
                        product,
                        version,
                        error = %err,
                        "NVD lookup failed; falling back to curated table"
                    );
                }
            }
        }

        lookup_hardcoded(product, version)
    }

    async fn query_nvd(
        &self,
        product: &str,
        version: &str,
        api_key: &str,
        http: &Client,
    ) -> anyhow::Result<Vec<MatchedAdvisory>> {
        let Some(cpe) = cpe_name_for_banner_product(product, version) else {
            anyhow::bail!("no CPE mapping for product token {product:?}");
        };

        let mut attempt = 0u32;
        loop {
            self.pace().await;

            let url = format!(
                "{}{}cpeName={}",
                self.nvd_base_url,
                if self.nvd_base_url.contains('?') {
                    "&"
                } else {
                    "?"
                },
                // NVD documents CPE names with literal `:` / `*` in the query
                // (see their cpeName examples). No `reqwest` `query` feature
                // in this workspace — build the URL explicitly.
                cpe
            );
            let response = http
                .get(&url)
                // apiKey in the header — never as a query parameter.
                .header("apiKey", api_key)
                .send()
                .await
                .context("NVD HTTP request failed")?;
            let status = response.status();

            if status.as_u16() == 429 {
                if attempt >= NVD_429_MAX_RETRIES {
                    anyhow::bail!("NVD HTTP 429 after {NVD_429_MAX_RETRIES} backoffs");
                }
                attempt += 1;
                tracing::warn!(attempt, "NVD rate-limited (429); backing off");
                tokio::time::sleep(NVD_429_BACKOFF).await;
                continue;
            }

            if status.as_u16() == 401 || status.as_u16() == 403 {
                anyhow::bail!("NVD rejected API key (HTTP {status})");
            }
            if !status.is_success() {
                anyhow::bail!("NVD returned HTTP {status}");
            }

            let body: serde_json::Value = http_body::read_json(response, MAX_SERVICE_BODY_BYTES)
                .await
                .context("NVD response was not valid JSON or exceeded the size cap")?;
            return Ok(parse_nvd_cve_response(&body));
        }
    }

    async fn pace(&self) {
        // Spin until we can record a stamp. Sleeps happen without holding the lock.
        loop {
            let maybe_wait = {
                let mut limiter = self.rate_limiter.lock().expect("nvd rate limiter");
                let now = Instant::now();
                while limiter
                    .stamps
                    .front()
                    .is_some_and(|t| now.duration_since(*t) >= NVD_WINDOW)
                {
                    limiter.stamps.pop_front();
                }
                if limiter.stamps.len() < limiter.max_per_window {
                    limiter.stamps.push_back(Instant::now());
                    None
                } else {
                    let oldest = *limiter.stamps.front().expect("at capacity ⇒ non-empty");
                    Some(
                        NVD_WINDOW.saturating_sub(now.duration_since(oldest))
                            + Duration::from_millis(5),
                    )
                }
            };
            match maybe_wait {
                None => return,
                Some(wait) => tokio::time::sleep(wait).await,
            }
        }
    }

    /// Number of distinct product+version keys already memoized (tests / diagnostics).
    pub fn cached_key_count(&self) -> usize {
        self.inner.lock().expect("version lookup cache lock").len()
    }

    /// Whether this cache will attempt live NVD queries.
    pub fn nvd_enabled(&self) -> bool {
        self.api_key.is_some()
    }
}

/// Map a `Server:` product token + version to a CPE 2.3 name NVD accepts.
/// Returns `None` for unrecognized products (NVD skipped → hardcoded fallback).
pub fn cpe_name_for_banner_product(product: &str, version: &str) -> Option<String> {
    let vendor_product = match product.to_ascii_lowercase().as_str() {
        "apache" => ("apache", "http_server"),
        // Historical NVD CPE; F5 acquired nginx — both appear in the wild.
        "nginx" => ("f5", "nginx"),
        _ => return None,
    };
    Some(format!(
        "cpe:2.3:a:{}:{}:{}:*:*:*:*:*:*:*",
        vendor_product.0, vendor_product.1, version
    ))
}

fn lookup_hardcoded(product: &str, version: &str) -> Vec<MatchedAdvisory> {
    KNOWN_VULNERABLE_VERSIONS
        .iter()
        .filter(|row| row.product_token.eq_ignore_ascii_case(product) && row.version == version)
        .map(|row| MatchedAdvisory {
            cve_ids: row.cve_ids.iter().map(|s| (*s).to_string()).collect(),
            advisory_urls: row.advisory_urls.iter().map(|s| (*s).to_string()).collect(),
            severity: row.severity,
            summary: row.summary.to_string(),
            source: SOURCE_HARDCODED_KNOWN_CVES.to_string(),
        })
        .collect()
}

/// Parse NVD CVE API 2.0 JSON into [`MatchedAdvisory`] rows (`source = nvd-api`).
fn parse_nvd_cve_response(body: &serde_json::Value) -> Vec<MatchedAdvisory> {
    let Some(vulns) = body.get("vulnerabilities").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in vulns {
        let Some(cve) = item.get("cve") else {
            continue;
        };
        let Some(id) = cve.get("id").and_then(|v| v.as_str()) else {
            continue;
        };

        let summary = cve
            .get("descriptions")
            .and_then(|d| d.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|e| e.get("lang").and_then(|l| l.as_str()) == Some("en"))
                    .or_else(|| arr.first())
            })
            .and_then(|e| e.get("value").and_then(|v| v.as_str()))
            .unwrap_or(id)
            .to_string();

        let severity = nvd_severity_from_metrics(cve.get("metrics"));

        let mut urls = Vec::new();
        urls.push(format!("https://nvd.nist.gov/vuln/detail/{id}"));
        if let Some(refs) = cve.get("references").and_then(|r| r.as_array()) {
            for r in refs.iter().take(5) {
                if let Some(u) = r.get("url").and_then(|v| v.as_str()) {
                    urls.push(u.to_string());
                }
            }
        }
        urls.sort();
        urls.dedup();

        out.push(MatchedAdvisory {
            cve_ids: vec![id.to_string()],
            advisory_urls: urls,
            severity,
            summary,
            source: SOURCE_NVD_API.to_string(),
        });
    }
    out
}

fn nvd_severity_from_metrics(metrics: Option<&serde_json::Value>) -> Severity {
    let Some(metrics) = metrics else {
        return Severity::Medium;
    };
    for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
        if let Some(arr) = metrics.get(key).and_then(|v| v.as_array())
            && let Some(sev) = arr
                .first()
                .and_then(|m| m.get("cvssData"))
                .and_then(|d| d.get("baseSeverity").or_else(|| d.get("baseScore")))
            && let Some(s) = sev.as_str()
        {
            return match s.to_ascii_uppercase().as_str() {
                "CRITICAL" => Severity::Critical,
                "HIGH" => Severity::High,
                "MEDIUM" | "MODERATE" => Severity::Medium,
                "LOW" => Severity::Low,
                _ => Severity::Medium,
            };
        }
    }
    Severity::Medium
}

/// `Apache/2.4.49 (Unix)` → product `Apache`, version `2.4.49`.
///
/// Accepts the common `Product/version …` shape used by Apache, nginx, and
/// similar banners. Returns `None` when the header is missing that shape
/// (no silent guesswork).
pub fn parse_server_banner(server_header: &str) -> Option<ParsedServerBanner> {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?x)
            ^\s*
            (?P<product>[A-Za-z][A-Za-z0-9._-]*)
            /
            (?P<version>\d+(?:\.\d+)*)
        ",
        )
        .expect("static Server: banner regex")
    });

    let caps = RE.captures(server_header.trim())?;
    Some(ParsedServerBanner {
        product: caps.name("product")?.as_str().to_string(),
        version: caps.name("version")?.as_str().to_string(),
    })
}

/// Scoped GET of `http://{host}/`, extract `Server:`, match NVD and/or curated CVEs.
pub async fn check_version_fingerprint(
    host: &str,
    http: &Client,
    token: &ScopeToken,
    cache: &VersionLookupCache,
) -> anyhow::Result<Vec<Candidate>> {
    assert_in_scope(token, host)?;

    let url = format!("http://{host}/");
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;

    let request_url = response.url().clone();
    let status = response.status();
    let banner = match response.headers().get(reqwest::header::SERVER) {
        Some(value) => match value.to_str() {
            Ok(s) => s.to_string(),
            Err(_) => {
                tracing::warn!(host, "Server: header is not valid ASCII; skipping");
                return Ok(Vec::new());
            }
        },
        None => return Ok(Vec::new()),
    };

    let Some(parsed) = parse_server_banner(&banner) else {
        return Ok(Vec::new());
    };

    let matches = cache.lookup(&parsed.product, &parsed.version, http).await;
    if matches.is_empty() {
        return Ok(Vec::new());
    }

    let mut all_cve_ids = Vec::new();
    let mut all_urls = Vec::new();
    let mut summaries = Vec::new();
    let mut severity = Severity::Low;
    let mut sources: Vec<String> = Vec::new();
    for m in &matches {
        all_cve_ids.extend(m.cve_ids.iter().cloned());
        all_urls.extend(m.advisory_urls.iter().cloned());
        summaries.push(m.summary.clone());
        sources.push(m.source.clone());
        if m.severity > severity {
            severity = m.severity;
        }
    }
    all_cve_ids.sort();
    all_cve_ids.dedup();
    all_urls.sort();
    all_urls.dedup();
    sources.sort();
    sources.dedup();
    // One source label when homogeneous; otherwise join (should not happen
    // with current prefer-NVD-then-fallback logic, which uses one backend).
    let source_label = sources.join(",");

    Ok(vec![Candidate {
        finding_draft: Finding {
            id: Uuid::new_v4(),
            target: host.to_string(),
            vuln_class: VulnClass::VulnerableSoftwareVersion,
            severity,
            discovered_at: Timestamp::now(),
            evidence: Evidence {
                raw_request: Some(format!("GET {request_url}")),
                raw_response: Some(format!("HTTP {status}\nServer: {banner}")),
                extra: serde_json::json!({
                    "banner": banner,
                    "product": parsed.product,
                    "version": parsed.version,
                    "cve_ids": all_cve_ids,
                    "advisory_urls": all_urls,
                    "source": source_label,
                    "source_limitation": if source_label == SOURCE_NVD_API {
                        "live NVD CVE API 2.0 CPE query; absence of further CVEs is not a clean bill of health"
                    } else {
                        "curated exact product+version rows (NVD unavailable, rejected, empty, or no CPE mapping)"
                    },
                    "summaries": summaries,
                    "reason": "live Server: banner matched a known-vulnerable version via the labeled source",
                }),
            },
        },
        confidence: Confidence::Confirmed,
    }])
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::scope::generate_dev_keypair;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Opts in to the relaxed address policy: these tests talk to loopback mock
    // servers and fixtures. The default policy is tested in `colonia_common`.
    fn token_for(domains: Vec<&str>) -> ScopeToken {
        let signing_key = generate_dev_keypair();
        let issued_at = Timestamp::now();
        let expires_at = issued_at + colonia_common::timestamp::Duration::hours(1);
        ScopeToken::sign_new(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            &signing_key,
        )
        .with_address_policy(colonia_common::net_policy::AddressPolicy::AllowPrivate)
    }

    fn sample_nvd_body(cve_id: &str) -> serde_json::Value {
        serde_json::json!({
            "resultsPerPage": 1,
            "startIndex": 0,
            "totalResults": 1,
            "format": "NVD_CVE",
            "version": "2.0",
            "timestamp": "2026-01-01T00:00:00.000",
            "vulnerabilities": [{
                "cve": {
                    "id": cve_id,
                    "descriptions": [{
                        "lang": "en",
                        "value": "Path traversal in Apache HTTP Server 2.4.49"
                    }],
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {
                                "baseSeverity": "CRITICAL"
                            }
                        }]
                    },
                    "references": [{
                        "url": "https://httpd.apache.org/security/vulnerabilities_24.html"
                    }]
                }
            }]
        })
    }

    #[test]
    fn parses_apache_and_nginx_banner_shapes() {
        let apache = parse_server_banner("Apache/2.4.49 (Unix)").expect("apache");
        assert_eq!(apache.product, "Apache");
        assert_eq!(apache.version, "2.4.49");

        let nginx = parse_server_banner("nginx/1.18.0").expect("nginx");
        assert_eq!(nginx.product, "nginx");
        assert_eq!(nginx.version, "1.18.0");

        assert!(parse_server_banner("cloudflare").is_none());
        assert!(parse_server_banner("").is_none());
    }

    #[test]
    fn cpe_mapping_covers_apache_and_nginx() {
        assert_eq!(
            cpe_name_for_banner_product("Apache", "2.4.49").as_deref(),
            Some("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
        );
        assert_eq!(
            cpe_name_for_banner_product("nginx", "1.3.9").as_deref(),
            Some("cpe:2.3:a:f5:nginx:1.3.9:*:*:*:*:*:*:*")
        );
        assert!(cpe_name_for_banner_product("cloudflare", "1.0").is_none());
    }

    #[test]
    fn curated_table_includes_fixture_cve_2021_41773() {
        let hits = lookup_hardcoded("Apache", "2.4.49");
        assert_eq!(hits.len(), 1);
        assert!(hits[0].cve_ids.iter().any(|id| id == "CVE-2021-41773"));
        assert_eq!(hits[0].source, SOURCE_HARDCODED_KNOWN_CVES);

        assert!(
            lookup_hardcoded("Apache", "2.4.68").is_empty(),
            "current fixture banner must not hit the curated table"
        );
    }

    #[tokio::test]
    async fn lookup_cache_memoizes_repeated_product_version() {
        let cache = VersionLookupCache::with_nvd_config(
            "http://127.0.0.1:9/unreachable".into(),
            None, // no key → hardcoded only
        );
        let http = Client::new();
        let first = cache.lookup("Apache", "2.4.49", &http).await;
        let second = cache.lookup("Apache", "2.4.49", &http).await;
        assert_eq!(first, second);
        assert_eq!(cache.cached_key_count(), 1);
        let _ = cache.lookup("Apache", "2.4.68", &http).await;
        assert_eq!(cache.cached_key_count(), 2);
        let again = cache.lookup("apache", "2.4.49", &http).await;
        assert_eq!(again, first);
        assert_eq!(cache.cached_key_count(), 2);
    }

    #[tokio::test]
    async fn nvd_success_labels_source_nvd_api() {
        let nvd = MockServer::start().await;
        let cpe = cpe_name_for_banner_product("Apache", "2.4.49").unwrap();
        Mock::given(method("GET"))
            .and(path("/rest/json/cves/2.0"))
            .and(query_param("cpeName", cpe.as_str()))
            .and(header("apiKey", "test-nvd-key"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(sample_nvd_body("CVE-2021-41773")),
            )
            .expect(1)
            .mount(&nvd)
            .await;

        let cache = VersionLookupCache::with_nvd_config(
            format!("{}/rest/json/cves/2.0", nvd.uri()),
            Some("test-nvd-key".into()),
        );
        let http = Client::new();
        let hits = cache.lookup("Apache", "2.4.49", &http).await;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].source, SOURCE_NVD_API);
        assert!(hits[0].cve_ids.iter().any(|id| id == "CVE-2021-41773"));
        assert!(cache.nvd_enabled());
    }

    #[tokio::test]
    async fn nvd_successful_empty_is_authoritative_no_hardcoded_fallback() {
        // Apache/2.4.49 IS in KNOWN_VULNERABLE_VERSIONS. A live NVD 200 with
        // zero vulnerabilities must still produce no match — the curated
        // table must not second-guess a successful clean result.
        let nvd = MockServer::start().await;
        let cpe = cpe_name_for_banner_product("Apache", "2.4.49").unwrap();
        Mock::given(method("GET"))
            .and(path("/rest/json/cves/2.0"))
            .and(query_param("cpeName", cpe.as_str()))
            .and(header("apiKey", "test-nvd-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "resultsPerPage": 0,
                "startIndex": 0,
                "totalResults": 0,
                "format": "NVD_CVE",
                "version": "2.0",
                "timestamp": "2026-01-01T00:00:00.000",
                "vulnerabilities": []
            })))
            .expect(1)
            .mount(&nvd)
            .await;

        let cache = VersionLookupCache::with_nvd_config(
            format!("{}/rest/json/cves/2.0", nvd.uri()),
            Some("test-nvd-key".into()),
        );
        let http = Client::new();
        let hits = cache.lookup("Apache", "2.4.49", &http).await;
        assert!(
            hits.is_empty(),
            "successful empty NVD must yield no advisories; hardcoded must not be consulted, got {hits:?}"
        );
        assert!(
            !hits.iter().any(|h| h.source == SOURCE_HARDCODED_KNOWN_CVES),
            "hardcoded source must never appear after a successful empty NVD response"
        );

        // End-to-end: check_version_fingerprint must also produce zero findings.
        let banner_host = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200).insert_header("Server", "Apache/2.4.49 (Unix)"),
            )
            .mount(&banner_host)
            .await;
        let host = banner_host.address().to_string();
        let token = token_for(vec![&host]);
        let candidates = check_version_fingerprint(&host, &http, &token, &cache)
            .await
            .expect("probe");
        assert!(
            candidates.is_empty(),
            "live clean NVD must mean no finding even when the banner is in the curated table, got {candidates:?}"
        );
    }

    #[tokio::test]
    async fn nvd_unreachable_falls_back_to_hardcoded() {
        let cache = VersionLookupCache::with_nvd_config(
            "http://127.0.0.1:9/no-nvd-here".into(),
            Some("test-nvd-key".into()),
        );
        let http = Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let hits = cache.lookup("Apache", "2.4.49", &http).await;
        assert_eq!(hits.len(), 1, "must fall back to curated row, got {hits:?}");
        assert_eq!(hits[0].source, SOURCE_HARDCODED_KNOWN_CVES);
        assert!(hits[0].cve_ids.iter().any(|id| id == "CVE-2021-41773"));
    }

    #[tokio::test]
    async fn nvd_rejected_key_falls_back_to_hardcoded() {
        let nvd = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/json/cves/2.0"))
            .and(header("apiKey", "bad-key"))
            .respond_with(ResponseTemplate::new(403).set_body_string("forbidden"))
            .expect(1)
            .mount(&nvd)
            .await;

        let cache = VersionLookupCache::with_nvd_config(
            format!("{}/rest/json/cves/2.0", nvd.uri()),
            Some("bad-key".into()),
        );
        let http = Client::new();
        let hits = cache.lookup("Apache", "2.4.49", &http).await;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].source, SOURCE_HARDCODED_KNOWN_CVES);
    }

    #[tokio::test]
    async fn nvd_429_then_success_after_backoff() {
        let nvd = MockServer::start().await;
        // First call 429, second 200 — confirms backoff path does not give up
        // immediately and still labels nvd-api on eventual success.
        Mock::given(method("GET"))
            .and(path("/rest/json/cves/2.0"))
            .respond_with(ResponseTemplate::new(429))
            .up_to_n_times(1)
            .expect(1)
            .mount(&nvd)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/json/cves/2.0"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(sample_nvd_body("CVE-2021-41773")),
            )
            .expect(1)
            .mount(&nvd)
            .await;

        let cache = VersionLookupCache::with_nvd_config(
            format!("{}/rest/json/cves/2.0", nvd.uri()),
            Some("test-nvd-key".into()),
        );
        let http = Client::new();
        let hits = cache.lookup("Apache", "2.4.49", &http).await;
        assert_eq!(hits[0].source, SOURCE_NVD_API);
    }

    #[tokio::test]
    async fn missing_api_key_never_calls_nvd_uses_hardcoded() {
        let nvd = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(sample_nvd_body("CVE-9999-0001")),
            )
            .expect(0)
            .mount(&nvd)
            .await;

        let cache =
            VersionLookupCache::with_nvd_config(format!("{}/rest/json/cves/2.0", nvd.uri()), None);
        let http = Client::new();
        let hits = cache.lookup("Apache", "2.4.49", &http).await;
        assert_eq!(hits[0].source, SOURCE_HARDCODED_KNOWN_CVES);
        assert!(!cache.nvd_enabled());
    }

    #[tokio::test]
    async fn check_version_fingerprint_records_nvd_source_in_evidence() {
        let nvd = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/rest/json/cves/2.0"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(sample_nvd_body("CVE-2021-41773")),
            )
            .mount(&nvd)
            .await;

        let banner_host = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200).insert_header("Server", "Apache/2.4.49 (Unix)"),
            )
            .mount(&banner_host)
            .await;

        let host = banner_host.address().to_string();
        let token = token_for(vec![&host]);
        let http = Client::new();
        let cache = VersionLookupCache::with_nvd_config(
            format!("{}/rest/json/cves/2.0", nvd.uri()),
            Some("test-nvd-key".into()),
        );

        let candidates = check_version_fingerprint(&host, &http, &token, &cache)
            .await
            .expect("probe");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0]
                .finding_draft
                .evidence
                .extra
                .get("source")
                .and_then(|v| v.as_str()),
            Some(SOURCE_NVD_API)
        );
    }

    #[tokio::test]
    async fn out_of_scope_host_is_rejected_before_any_request() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200).insert_header("Server", "Apache/2.4.49 (Unix)"),
            )
            .expect(0)
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec!["totally-different.example.com"]);
        let http = Client::new();
        let cache = VersionLookupCache::with_nvd_config("http://127.0.0.1:9/unused".into(), None);

        let result = check_version_fingerprint(&host, &http, &token, &cache).await;
        assert!(
            result.is_err(),
            "out-of-scope must fail via assert_in_scope"
        );

        let received = mock_server
            .received_requests()
            .await
            .expect("mock server must support request recording");
        assert!(
            received.is_empty(),
            "out-of-scope host must never be queried, got {} request(s)",
            received.len()
        );
    }

    #[tokio::test]
    async fn wiremock_vulnerable_banner_is_flagged_with_real_cve() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200).insert_header("Server", "Apache/2.4.49 (Unix)"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![&host]);
        let http = Client::new();
        let cache = VersionLookupCache::with_nvd_config("http://127.0.0.1:9/unused".into(), None);

        let candidates = check_version_fingerprint(&host, &http, &token, &cache)
            .await
            .expect("vulnerable banner probe must succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::VulnerableSoftwareVersion
        );
        assert_eq!(candidates[0].confidence, Confidence::Confirmed);

        let extra = &candidates[0].finding_draft.evidence.extra;
        assert_eq!(
            extra.get("banner").and_then(|v| v.as_str()),
            Some("Apache/2.4.49 (Unix)")
        );
        assert_eq!(
            extra.get("source").and_then(|v| v.as_str()),
            Some(SOURCE_HARDCODED_KNOWN_CVES)
        );
        let cves = extra
            .get("cve_ids")
            .and_then(|v| v.as_array())
            .expect("cve_ids array");
        assert!(
            cves.iter().any(|v| v.as_str() == Some("CVE-2021-41773")),
            "must cite the real CVE, got {cves:?}"
        );
    }

    #[tokio::test]
    async fn wiremock_current_banner_produces_zero_findings() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200).insert_header("Server", "Apache/2.4.68 (Unix)"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![&host]);
        let http = Client::new();
        let cache = VersionLookupCache::with_nvd_config("http://127.0.0.1:9/unused".into(), None);

        let candidates = check_version_fingerprint(&host, &http, &token, &cache)
            .await
            .expect("current banner probe must succeed");
        assert!(
            candidates.is_empty(),
            "Apache/2.4.68 must produce zero findings, got {candidates:?}"
        );
    }

    // ---- real fixture stack (8090 old / 8091 current) -------------------

    #[tokio::test]
    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    async fn fixture_version_banner_old_host_is_flagged_with_cve_2021_41773() {
        let host = "localhost:8090";
        let token = token_for(vec![host]);
        let http = Client::new();
        // No NVD key in CI unit path for this fixture — curated table must hit.
        let cache = VersionLookupCache::with_nvd_config("http://127.0.0.1:9/unused".into(), None);

        let candidates = check_version_fingerprint(host, &http, &token, &cache)
            .await
            .expect("version-banner-old-host probe must succeed");
        assert_eq!(
            candidates.len(),
            1,
            "old banner must produce one VulnerableSoftwareVersion, got: {candidates:?}"
        );
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::VulnerableSoftwareVersion
        );
        let extra = &candidates[0].finding_draft.evidence.extra;
        assert_eq!(
            extra.get("banner").and_then(|v| v.as_str()),
            Some("Apache/2.4.49 (Unix)")
        );
        assert_eq!(
            extra.get("source").and_then(|v| v.as_str()),
            Some(SOURCE_HARDCODED_KNOWN_CVES)
        );
        let cves = extra
            .get("cve_ids")
            .and_then(|v| v.as_array())
            .expect("cve_ids");
        assert!(
            cves.iter().any(|v| v.as_str() == Some("CVE-2021-41773")),
            "fixture old banner must match CVE-2021-41773, got {cves:?}"
        );
    }

    #[tokio::test]
    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    async fn fixture_version_banner_current_host_produces_zero_findings() {
        let host = "localhost:8091";
        let token = token_for(vec![host]);
        let http = Client::new();
        let cache = VersionLookupCache::with_nvd_config("http://127.0.0.1:9/unused".into(), None);

        let candidates = check_version_fingerprint(host, &http, &token, &cache)
            .await
            .expect("version-banner-current-host probe must succeed");
        assert!(
            candidates.is_empty(),
            "current banner must produce zero findings, got: {candidates:?}"
        );
    }
}
