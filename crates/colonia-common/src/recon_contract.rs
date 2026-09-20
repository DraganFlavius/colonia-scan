//! The contract between recon (DNS discovery) and everything downstream of
//! it. Defining [`DnsResolve`] here — rather than in `colonia-recon` — lets
//! `colonia-validator` and `colonia-prover` depend on the trait without
//! depending on any concrete resolver implementation, and lets every
//! consumer's tests substitute [`FakeDnsResolve`] instead of writing their
//! own slightly-different fake.

use std::net::IpAddr;

use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// The DNS facts gathered for a single host during recon.
///
/// `cname_chain` is ordered from the queried host outward — e.g. for
/// `www.example.com -> cdn.example.com -> edge.provider.net`, this is
/// `["cdn.example.com", "edge.provider.net"]`. An empty chain means the host
/// has no CNAME (it may still have `a_records`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconResult {
    pub host: String,
    pub cname_chain: Vec<String>,
    pub a_records: Vec<IpAddr>,
}

/// Abstraction over "can resolve DNS for a host", so validators, provers,
/// and their tests don't need a live resolver.
///
/// # Invariant
/// Implementations must not themselves perform any scope check — the caller
/// (recon orchestration code) is responsible for calling
/// [`crate::scope::assert_in_scope`] before invoking these methods with any
/// user- or attacker-influenced `host`. This trait's job is DNS resolution,
/// not authorization.
///
/// # `#[async_trait]`, not native `async fn`
/// This trait used to use plain `async fn` (with
/// `#[allow(async_fn_in_trait)]`), on the reasoning that nothing in the
/// workspace needed `dyn DnsResolve`. `colonia-recon`'s `Recon` struct now
/// does — it's built around dependency injection (`Box<dyn DnsResolve>`,
/// a real resolver in production, [`FakeDnsResolve`] in tests) specifically
/// so its test suite never has to make a real DNS query. Native `async fn`
/// in a trait produces a per-implementation opaque future type, which is
/// **not object-safe**; `Box<dyn DnsResolve>` does not compile against a
/// trait defined that way. `#[async_trait]` desugars each `async fn` into
/// an ordinary method returning `Pin<Box<dyn Future<Output = ...> + Send>>`,
/// which restores object-safety at the cost of one heap allocation per
/// call — a non-issue next to the network I/O each call already does.
#[async_trait]
pub trait DnsResolve {
    /// Resolves the single CNAME target for `host`, if any. Returns
    /// `Ok(None)` — not an error — when `host` has no CNAME record.
    async fn resolve_cname(&self, host: &str) -> Result<Option<String>>;
    /// Resolves all A records for `host`. Returns an empty `Vec` — not an
    /// error — when there are none.
    async fn resolve_a(&self, host: &str) -> Result<Vec<IpAddr>>;
    /// Resolves all TXT records for `name`. Returns an empty `Vec` — not
    /// an error — when there are none.
    ///
    /// Each returned `String` is one TXT RDATA value (character-strings
    /// within a single TXT RR are concatenated, matching common SPF/DMARC
    /// consumers). Multiple TXT RRs become multiple entries. Used by
    /// Milestone 2 DNS-hygiene checks (SPF/DMARC); there is no Docker DNS
    /// fixture — tests use [`FakeDnsResolve`] with canned TXT records.
    async fn resolve_txt(&self, name: &str) -> Result<Vec<String>>;
}

/// A canned [`DnsResolve`] implementation for tests, driven entirely by
/// data supplied via [`FakeDnsResolve::with_cname`] /
/// [`FakeDnsResolve::with_a_records`] / [`FakeDnsResolve::with_txt`].
/// Available behind the `test-support` feature so downstream crates
/// (`colonia-validator`, `colonia-prover`, ...) and their test suites
/// don't each write a slightly different fake.
#[cfg(feature = "test-support")]
#[derive(Debug, Clone, Default)]
pub struct FakeDnsResolve {
    cnames: std::collections::HashMap<String, String>,
    a_records: std::collections::HashMap<String, Vec<IpAddr>>,
    txt_records: std::collections::HashMap<String, Vec<String>>,
}

#[cfg(feature = "test-support")]
impl FakeDnsResolve {
    /// An empty fake that resolves nothing until configured.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `host`'s single CNAME target for subsequent
    /// [`DnsResolve::resolve_cname`] calls.
    pub fn with_cname(mut self, host: impl Into<String>, target: impl Into<String>) -> Self {
        self.cnames.insert(host.into(), target.into());
        self
    }

    /// Registers `host`'s A records for subsequent
    /// [`DnsResolve::resolve_a`] calls.
    pub fn with_a_records(mut self, host: impl Into<String>, records: Vec<IpAddr>) -> Self {
        self.a_records.insert(host.into(), records);
        self
    }

    /// Registers `name`'s TXT records for subsequent
    /// [`DnsResolve::resolve_txt`] calls (e.g. canned SPF/DMARC strings).
    pub fn with_txt(mut self, name: impl Into<String>, records: Vec<String>) -> Self {
        self.txt_records.insert(name.into(), records);
        self
    }
}

#[cfg(feature = "test-support")]
#[async_trait]
impl DnsResolve for FakeDnsResolve {
    async fn resolve_cname(&self, host: &str) -> Result<Option<String>> {
        Ok(self.cnames.get(host).cloned())
    }

    async fn resolve_a(&self, host: &str) -> Result<Vec<IpAddr>> {
        Ok(self.a_records.get(host).cloned().unwrap_or_default())
    }

    async fn resolve_txt(&self, name: &str) -> Result<Vec<String>> {
        Ok(self.txt_records.get(name).cloned().unwrap_or_default())
    }
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn fake_resolver_round_trips_cname_and_a_records() {
        let resolver = FakeDnsResolve::new()
            .with_cname("www.example.com", "cdn.example.net")
            .with_a_records(
                "cdn.example.net",
                vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
            );

        let cname = resolver.resolve_cname("www.example.com").await.unwrap();
        assert_eq!(cname.as_deref(), Some("cdn.example.net"));

        let a_records = resolver.resolve_a("cdn.example.net").await.unwrap();
        assert_eq!(a_records, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]);

        // Hosts with no configured data resolve to None/empty, not an error.
        assert!(
            resolver
                .resolve_cname("unknown.example.com")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            resolver
                .resolve_a("unknown.example.com")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn fake_resolver_round_trips_txt_records() {
        let resolver = FakeDnsResolve::new().with_txt(
            "example.com",
            vec!["v=spf1 -all".to_string(), "v=DMARC1; p=reject;".to_string()],
        );

        let txt = resolver.resolve_txt("example.com").await.unwrap();
        assert_eq!(
            txt,
            vec!["v=spf1 -all".to_string(), "v=DMARC1; p=reject;".to_string(),]
        );
        assert!(
            resolver
                .resolve_txt("unknown.example.com")
                .await
                .unwrap()
                .is_empty()
        );
    }
}
