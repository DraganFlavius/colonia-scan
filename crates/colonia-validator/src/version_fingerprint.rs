//! Version-banner fingerprinting (Milestone 3).
//!
//! # What this module proves
//! A live HTTP response advertises a `Server:` product/version that matches
//! a **curated, exact** row in [`KNOWN_VULNERABLE_VERSIONS`]. Evidence always
//! carries the raw banner, specific CVE ID(s), and the data-source label —
//! never a vague "this version is old."
//!
//! # Data-source decision (see also `CONTRACT.md`)
//! Live OSV is package-ecosystem oriented and does not cleanly model
//! infrastructure `Server:` banners. Live NVD CPE matching would fit the
//! product model but requires API-key rate limits unsuitable for a first-wave
//! unattended multi-host scan. This wave therefore uses fingerprint
//! **extraction** plus a small, explicitly labeled hardcoded table
//! (`source = "colonia-hardcoded-known-cves"`). Absence of a finding does
//! **not** mean the banner is safe.
//!
//! # Future extension (noted, not implemented)
//! HTML/JS asset paths (outdated front-end libraries) are a natural next
//! surface and a much better OSV fit than `Server:` headers.
//!
//! # Caching
//! [`VersionLookupCache`] memoizes product+version → advisory matches for
//! the lifetime of one `colonia run`, so repeating banners across hosts do
//! not re-walk the table (and so a future live backend can share the seam).

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use anyhow::Context;
use chrono::Utc;
use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::validator_contract::{Candidate, Confidence};
use regex::Regex;
use reqwest::Client;
use uuid::Uuid;

/// Stable `evidence.extra.source` value for this wave's curated table.
pub const SOURCE_HARDCODED_KNOWN_CVES: &str = "colonia-hardcoded-known-cves";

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
/// Grow deliberately; do not pretend this is a live vulnerability feed.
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

/// Process-local memoization of product+version → advisory matches for one
/// `colonia run`. Thread-safe; empty `Vec` means "looked up, no curated hit."
#[derive(Debug, Default)]
pub struct VersionLookupCache {
    inner: Mutex<HashMap<(String, String), Vec<MatchedAdvisory>>>,
}

impl VersionLookupCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Exact product-token + version lookup against [`KNOWN_VULNERABLE_VERSIONS`].
    /// Results are cached under a normalized `(product_lower, version)` key.
    pub fn lookup(&self, product: &str, version: &str) -> Vec<MatchedAdvisory> {
        let key = (product.to_ascii_lowercase(), version.to_string());
        {
            let guard = self.inner.lock().expect("version lookup cache lock");
            if let Some(cached) = guard.get(&key) {
                return cached.clone();
            }
        }

        let matches = lookup_hardcoded(product, version);
        let mut guard = self.inner.lock().expect("version lookup cache lock");
        guard.entry(key).or_insert_with(|| matches.clone());
        matches
    }

    /// Number of distinct product+version keys already memoized (tests / diagnostics).
    pub fn cached_key_count(&self) -> usize {
        self.inner.lock().expect("version lookup cache lock").len()
    }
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

/// Scoped GET of `http://{host}/`, extract `Server:`, match curated CVEs.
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

    let matches = cache.lookup(&parsed.product, &parsed.version);
    if matches.is_empty() {
        return Ok(Vec::new());
    }

    // One finding per host covering every curated advisory that hit this banner.
    let mut all_cve_ids = Vec::new();
    let mut all_urls = Vec::new();
    let mut summaries = Vec::new();
    let mut severity = Severity::Low;
    for m in &matches {
        all_cve_ids.extend(m.cve_ids.iter().cloned());
        all_urls.extend(m.advisory_urls.iter().cloned());
        summaries.push(m.summary.clone());
        if m.severity > severity {
            severity = m.severity;
        }
    }
    all_cve_ids.sort();
    all_cve_ids.dedup();
    all_urls.sort();
    all_urls.dedup();

    Ok(vec![Candidate {
        finding_draft: Finding {
            id: Uuid::new_v4(),
            target: host.to_string(),
            vuln_class: VulnClass::VulnerableSoftwareVersion,
            severity,
            discovered_at: Utc::now(),
            evidence: Evidence {
                raw_request: Some(format!("GET {request_url}")),
                raw_response: Some(format!("HTTP {status}\nServer: {banner}")),
                extra: serde_json::json!({
                    "banner": banner,
                    "product": parsed.product,
                    "version": parsed.version,
                    "cve_ids": all_cve_ids,
                    "advisory_urls": all_urls,
                    "source": SOURCE_HARDCODED_KNOWN_CVES,
                    "source_limitation": "curated exact product+version rows; not a live NVD/OSV query",
                    "summaries": summaries,
                    "reason": "live Server: banner exact-matches a curated known-vulnerable version row",
                }),
            },
        },
        confidence: Confidence::Confirmed,
    }])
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

    #[test]
    fn lookup_cache_memoizes_repeated_product_version() {
        let cache = VersionLookupCache::new();
        let first = cache.lookup("Apache", "2.4.49");
        let second = cache.lookup("Apache", "2.4.49");
        assert_eq!(first, second);
        assert_eq!(cache.cached_key_count(), 1);
        let _ = cache.lookup("Apache", "2.4.68");
        assert_eq!(cache.cached_key_count(), 2);
        let again = cache.lookup("apache", "2.4.49"); // case-normalized key
        assert_eq!(again, first);
        assert_eq!(cache.cached_key_count(), 2);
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
        let cache = VersionLookupCache::new();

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
        let cache = VersionLookupCache::new();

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
        let cache = VersionLookupCache::new();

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
    async fn fixture_version_banner_old_host_is_flagged_with_cve_2021_41773() {
        if !fixture_tests_enabled() {
            return;
        }
        let host = "localhost:8090";
        let token = token_for(vec![host]);
        let http = Client::new();
        let cache = VersionLookupCache::new();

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
    async fn fixture_version_banner_current_host_produces_zero_findings() {
        if !fixture_tests_enabled() {
            return;
        }
        let host = "localhost:8091";
        let token = token_for(vec![host]);
        let http = Client::new();
        let cache = VersionLookupCache::new();

        let candidates = check_version_fingerprint(host, &http, &token, &cache)
            .await
            .expect("version-banner-current-host probe must succeed");
        assert!(
            candidates.is_empty(),
            "current banner must produce zero findings, got: {candidates:?}"
        );
    }
}
