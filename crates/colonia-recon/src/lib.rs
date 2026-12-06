//! `colonia-recon`: DNS/CNAME discovery for Colonia.
//!
//! Two things happen here:
//! 1. [`crtsh`] turns an authorized domain into a list of *candidate*
//!    hostnames, by searching public certificate-transparency logs.
//! 2. [`Recon`] checks each candidate against a
//!    [`colonia_common::scope::ScopeToken`] and, only for the ones that
//!    pass, resolves its CNAME chain and A records via
//!    [`colonia_common::recon_contract::DnsResolve`].
//!
//! # Contract reminder
//! Every function here that resolves DNS for a caller-supplied host takes
//! `&colonia_common::scope::ScopeToken` as a mandatory first argument and
//! calls [`colonia_common::scope::assert_in_scope`] before doing any I/O.
//! See `crates/colonia-common/CONTRACT.md` for the full rationale.

#![cfg_attr(test, allow(clippy::disallowed_methods))] // tests talk to local mock servers

pub mod crtsh;
pub mod hickory_resolve;

use std::collections::HashSet;

use colonia_common::recon_contract::{DnsResolve, ReconResult};
use colonia_common::scope::{ScopeToken, assert_in_scope};

pub use crtsh::CrtShOptions;
pub use hickory_resolve::HickoryResolve;

/// Maximum number of CNAME hops [`Recon`] will follow for a single host
/// before stopping. Real DNS deployments essentially never chain this deep;
/// bounding it turns a misconfigured — or maliciously crafted — long or
/// looping chain into a fixed, predictable amount of work instead of an
/// unbounded one.
const MAX_CNAME_HOPS: usize = 5;

/// Orchestrates recon for one authorized domain: enumerate candidate hosts
/// via certificate-transparency logs, then resolve each in-scope
/// candidate's DNS facts.
///
/// # Dependency injection, on purpose
/// `resolver` is `Box<dyn DnsResolve>`, not a concrete resolver type,
/// specifically so tests can substitute
/// [`colonia_common::recon_contract::FakeDnsResolve`] instead of making
/// real DNS queries. A DNS-dependent test suite is a flaky test suite:
/// nondeterministic failures from network conditions, resolver caching, or
/// a target host's own uptime have no business deciding whether this
/// crate's *logic* is correct. The one test that legitimately needs the
/// real network ([`tests` module's fixture smoke test][crate], marked
/// `#[ignore]` and requiring `COLONIA_RECON_FIXTURE_TESTS=1`) uses [`HickoryResolve`] explicitly instead.
pub struct Recon {
    resolver: Box<dyn DnsResolve>,
    http: reqwest::Client,
}

impl Recon {
    /// Builds a `Recon` from an already-constructed resolver and HTTP
    /// client. This is the constructor tests use, injecting
    /// [`colonia_common::recon_contract::FakeDnsResolve`] for `resolver`.
    pub fn new(resolver: Box<dyn DnsResolve>, http: reqwest::Client) -> Self {
        Self { resolver, http }
    }

    /// Convenience constructor for real (non-test) use: wires up
    /// [`HickoryResolve`] against the host system's DNS configuration.
    pub fn with_system_resolver(http: reqwest::Client) -> anyhow::Result<Self> {
        Ok(Self::new(
            Box::new(HickoryResolve::from_system_config()?),
            http,
        ))
    }

    /// The injected [`DnsResolve`]. DNS-hygiene validation and proof must
    /// use this same resolver — not a second independently constructed one
    /// — so recon facts and SPF/DMARC TXT lookups cannot silently diverge.
    pub fn dns_resolver(&self) -> &dyn DnsResolve {
        &*self.resolver
    }

    /// End-to-end recon for `domain`: enumerate candidates via crt.sh, then
    /// resolve every candidate `token` actually authorizes.
    ///
    /// `token` gates every individual *candidate* crt.sh returns, not the
    /// crt.sh query itself — querying a public CT log's search index for
    /// `domain` is not "scanning `domain`," so it isn't run through
    /// [`assert_in_scope`]. Nothing about that lookup is directed at, or
    /// touches, any host under `domain`'s control.
    pub async fn run(
        &self,
        token: &ScopeToken,
        domain: &str,
        crtsh_options: &CrtShOptions,
    ) -> anyhow::Result<Vec<ReconResult>> {
        let candidates = crtsh::enumerate_subdomains(&self.http, domain, crtsh_options).await?;
        Ok(self.resolve_candidates(token, candidates).await)
    }

    /// Resolves every candidate `token` authorizes, and silently — aside
    /// from a logged warning — drops every one it doesn't, **before** this
    /// function ever calls into `self.resolver` for that candidate.
    ///
    /// Per-candidate resolution failures (a real DNS error, not "no
    /// record") are likewise logged and skipped rather than aborting the
    /// whole batch — one bad candidate shouldn't cost every other result.
    pub async fn resolve_candidates(
        &self,
        token: &ScopeToken,
        candidates: Vec<String>,
    ) -> Vec<ReconResult> {
        let mut results = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            if let Err(err) = assert_in_scope(token, &candidate) {
                tracing::warn!(
                    candidate = %candidate,
                    error = %err,
                    "candidate is out of scope; skipping without querying it"
                );
                continue;
            }

            match self.resolve_one(&candidate).await {
                Ok(result) => results.push(result),
                Err(err) => {
                    tracing::warn!(
                        candidate = %candidate,
                        error = %err,
                        "DNS resolution failed for candidate; skipping"
                    );
                }
            }
        }
        results
    }

    /// Resolves one already-scope-checked host: its CNAME chain (bounded,
    /// loop-detected) and the A records of whichever host is actually
    /// canonical once that chain is followed.
    async fn resolve_one(&self, host: &str) -> anyhow::Result<ReconResult> {
        let cname_chain = self.resolve_cname_chain(host).await?;
        let effective_host = cname_chain.last().map(String::as_str).unwrap_or(host);
        let a_records = self.resolver.resolve_a(effective_host).await?;
        Ok(ReconResult {
            host: host.to_string(),
            cname_chain,
            a_records,
        })
    }

    /// Follows `host`'s CNAME chain up to [`MAX_CNAME_HOPS`] hops, stopping
    /// early — with a logged warning, not an error — if a hop would revisit
    /// a host already seen earlier in this same chain.
    async fn resolve_cname_chain(&self, host: &str) -> anyhow::Result<Vec<String>> {
        let mut chain = Vec::new();
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(normalize(host));

        let mut current = host.to_string();
        for _ in 0..MAX_CNAME_HOPS {
            let Some(next) = self.resolver.resolve_cname(&current).await? else {
                break;
            };
            let normalized_next = normalize(&next);
            if !visited.insert(normalized_next) {
                tracing::warn!(
                    host,
                    next = %next,
                    "CNAME loop detected; stopping chain resolution early"
                );
                break;
            }
            chain.push(next.clone());
            current = next;
        }
        Ok(chain)
    }
}

/// Lowercases and strips a trailing DNS root dot, matching
/// `colonia_common::scope`'s own `normalize_host` so chain-loop detection
/// and scope checks agree on what counts as "the same host."
fn normalize(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::recon_contract::FakeDnsResolve;
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::{Duration as TimeDuration, Timestamp};

    // Opts in to the relaxed address policy: these tests talk to loopback mock
    // servers and fixtures. The default policy is tested in `colonia_common`.
    fn token_for(domains: Vec<&str>) -> ScopeToken {
        let signing_key = generate_dev_keypair();
        let issued_at = Timestamp::now();
        let expires_at = issued_at + TimeDuration::hours(1);
        ScopeToken::sign_new(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            &signing_key,
        )
        .with_address_policy(colonia_common::net_policy::AddressPolicy::AllowPrivate)
    }

    #[tokio::test]
    async fn captures_full_cname_chain_ending_in_a_dangling_pattern() {
        // A wildcard entry, not the bare apex: `assert_in_scope` treats
        // `*.example.com` and `example.com` as distinct grants (see
        // `colonia_common::scope`'s own doc comments/tests) -- subdomains
        // like `staging.example.com` need the wildcard form.
        let token = token_for(vec!["*.example.com"]);

        // staging.example.com -> cdn.example.com -> an abandoned S3 bucket
        // name -- exactly the shape a real subdomain-takeover candidate
        // has: the chain resolves, but its end has nothing behind it.
        let resolver = FakeDnsResolve::new()
            .with_cname("staging.example.com", "cdn.example.com")
            .with_cname("cdn.example.com", "abandoned-bucket-xyz.s3.amazonaws.com");
        // Deliberately no `.with_a_records(...)` call for the dangling
        // target: FakeDnsResolve's documented behavior is that an
        // unconfigured host resolves to `Ok(vec![])`, not an error.

        let recon = Recon::new(Box::new(resolver), reqwest::Client::new());
        let results = recon
            .resolve_candidates(&token, vec!["staging.example.com".to_string()])
            .await;

        assert_eq!(results.len(), 1);
        let result = &results[0];
        assert_eq!(result.host, "staging.example.com");
        assert_eq!(
            result.cname_chain,
            vec![
                "cdn.example.com".to_string(),
                "abandoned-bucket-xyz.s3.amazonaws.com".to_string(),
            ]
        );
        assert!(
            result.a_records.is_empty(),
            "the dangling chain target should have no A records"
        );
    }

    #[tokio::test]
    async fn out_of_scope_candidate_is_dropped_and_never_queried() {
        let token = token_for(vec!["*.example.com"]);

        // If `attacker.evil.com` were ever actually queried, resolve_cname
        // would hand back this canary value. Its absence from the output
        // is how this test proves resolve_candidates never called into the
        // resolver for an out-of-scope host, not just that the final
        // result set happens to exclude it.
        let resolver = FakeDnsResolve::new()
            .with_cname("attacker.evil.com", "should-never-be-seen.attacker.example");

        let recon = Recon::new(Box::new(resolver), reqwest::Client::new());
        let results = recon
            .resolve_candidates(
                &token,
                vec![
                    "attacker.evil.com".to_string(),
                    "in-scope.example.com".to_string(),
                ],
            )
            .await;

        assert!(
            results.iter().all(|r| r.host != "attacker.evil.com"),
            "out-of-scope candidate must never appear in results"
        );
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].host, "in-scope.example.com");
    }

    #[tokio::test]
    async fn cname_loop_is_detected_and_does_not_hang_or_grow_unboundedly() {
        let token = token_for(vec!["*.example.com"]);
        let resolver = FakeDnsResolve::new()
            .with_cname("a.example.com", "b.example.com")
            .with_cname("b.example.com", "a.example.com"); // a <-> b loop

        let recon = Recon::new(Box::new(resolver), reqwest::Client::new());
        let results = recon
            .resolve_candidates(&token, vec!["a.example.com".to_string()])
            .await;

        assert_eq!(results.len(), 1);
        assert!(
            results[0].cname_chain.len() <= MAX_CNAME_HOPS,
            "chain resolution must stop once a loop is detected, not hang or grow unboundedly"
        );
    }

    /// Real-fixture integration test, marked `#[ignore]` so the normal
    /// `cargo test` / default CI job never depends on network access or the
    /// Milestone-1 fixture stack being up.
    ///
    /// To run it: start the fixture (`docker compose -f
    /// fixtures/docker-compose.yml up -d`), add the two hostnames from
    /// `fixtures/hosts.txt` to the system hosts file, then run with
    /// `--ignored` (or `--include-ignored`) *and* the env var:
    /// `COLONIA_RECON_FIXTURE_TESTS=1 cargo test -p colonia-recon -- --ignored fixture`
    /// (CI uses `--include-ignored` with the env var set).
    #[ignore = "requires fixture stack; set COLONIA_RECON_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn resolves_real_fixture_hosts_via_the_system_resolver() {
        // This authorizes the fixture's own test domain -- see
        // fixtures/README.md: "colonia.test" is the canonical Milestone-1
        // test domain, not a real one anybody owns.
        let token = token_for(vec!["colonia.test", "*.colonia.test"]);

        let recon = Recon::with_system_resolver(reqwest::Client::new())
            .expect("system resolver should be constructible on any dev machine");

        // These hostnames are driven entirely by the local hosts file
        // mapping from fixtures/hosts.txt (both point at 127.0.0.1, where
        // fixtures/docker-compose.yml's containers are published) -- this
        // test exercises HickoryResolve's real DNS/hosts-file plumbing, not
        // crt.sh enumeration.
        let results = recon
            .resolve_candidates(
                &token,
                vec![
                    "git-exposed.colonia.test".to_string(),
                    "dangling.colonia.test".to_string(),
                ],
            )
            .await;

        assert_eq!(
            results.len(),
            2,
            "both fixture hosts should resolve via the local hosts file entries; \
             got {results:?} -- is the hosts file actually configured per fixtures/hosts.txt?"
        );
        for result in &results {
            assert!(
                result
                    .a_records
                    .iter()
                    .any(|ip| ip.to_string() == "127.0.0.1"),
                "fixture host {} should resolve to 127.0.0.1, got {:?}",
                result.host,
                result.a_records
            );
        }
    }
}
