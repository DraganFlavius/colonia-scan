//! The real, network-touching [`DnsResolve`] implementation, backed by
//! `hickory-resolver`. Everything else in this crate is written against the
//! trait, not this type, specifically so tests never need to instantiate
//! this struct at all.

use std::net::IpAddr;

use anyhow::{Context, Result};
use async_trait::async_trait;
use colonia_common::recon_contract::DnsResolve;
use hickory_resolver::config::ResolveHosts;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::rdata::TXT;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::{Resolver, TokioResolver};

/// A [`DnsResolve`] backed by a real `hickory-resolver` [`TokioResolver`],
/// configured from the host system's own DNS settings (`/etc/resolv.conf`
/// on Unix, the registry on Windows).
pub struct HickoryResolve {
    resolver: TokioResolver,
}

impl HickoryResolve {
    /// Builds a resolver from the system's own DNS configuration.
    ///
    /// # Hosts-file behavior
    /// Explicitly forces [`ResolveHosts::Always`] (rather than leaving the
    /// library default of `Auto`) so this resolver always consults the
    /// system hosts file (`/etc/hosts`, or the Windows-side hosts file)
    /// before querying DNS, on every platform this runs on — this is what a
    /// normal OS-level resolver (and `curl`, which the fixture's own
    /// `verify.sh` uses) does, and Milestone 1's fixture depends on hosts
    /// file entries (`fixtures/hosts.txt`) resolving correctly for
    /// `*.colonia.test`, which is not a real, publicly-routable TLD.
    pub fn from_system_config() -> Result<Self> {
        let mut builder = Resolver::builder_tokio()
            .map_err(|err| anyhow::anyhow!("failed to read system DNS configuration: {err}"))?;
        builder.options_mut().use_hosts_file = ResolveHosts::Always;
        let resolver = builder
            .build()
            .map_err(|err| anyhow::anyhow!("failed to build DNS resolver: {err}"))?;
        Ok(Self { resolver })
    }
}

/// Ensures `host` is queried as a fully-qualified domain name (trailing
/// `.`), which hickory's own docs note is the cheapest form of lookup: it
/// skips retrying against `ResolverConfig::domain`/`search` suffixes that
/// don't apply to us anyway (we're always given exact hostnames, not
/// short/unqualified names to search-complete).
fn to_fqdn(host: &str) -> String {
    if host.ends_with('.') {
        host.to_string()
    } else {
        format!("{host}.")
    }
}

/// Strips the trailing root `.` hickory's `Name::to_string()` includes, so
/// results match the plain-hostname convention used everywhere else in this
/// workspace (`ScopeToken`'s own `normalize_host`, `FakeDnsResolve`, ...).
fn normalize_name(name: &hickory_resolver::proto::rr::Name) -> String {
    name.to_string().trim_end_matches('.').to_ascii_lowercase()
}

/// True if `err` represents a legitimate "this name doesn't exist" or "this
/// name exists but has no record of the requested type" answer -- both of
/// which [`DnsResolve`]'s contract requires surfacing as `Ok(None)` /
/// `Ok(vec![])`, not as an `Err`. Any other `NetError` (timeout, I/O,
/// SERVFAIL, malformed response, ...) is a real failure and is propagated.
fn is_no_records(err: &NetError) -> bool {
    matches!(
        err,
        NetError::Dns(DnsError::NoRecordsFound(no_records))
            if matches!(no_records.response_code, ResponseCode::NXDomain | ResponseCode::NoError)
    )
}

/// Reassemble one TXT RDATA value per RFC 1035 §3.3.14: concatenate every
/// `<character-string>` in the record **with no added separator**. SPF (and
/// similar) records are sometimes split across character-strings for length;
/// inserting a space/comma between chunks would corrupt the policy string.
fn concatenate_txt_character_strings(txt: &TXT) -> String {
    let mut out = String::new();
    for chunk in txt.txt_data.iter() {
        out.push_str(&String::from_utf8_lossy(chunk));
    }
    out
}

#[async_trait]
impl DnsResolve for HickoryResolve {
    async fn resolve_cname(&self, host: &str) -> Result<Option<String>> {
        let fqdn = to_fqdn(host);
        match self.resolver.lookup(fqdn.as_str(), RecordType::CNAME).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .find_map(|record| match &record.data {
                    RData::CNAME(cname) => Some(normalize_name(&cname.0)),
                    _ => None,
                })),
            Err(err) if is_no_records(&err) => Ok(None),
            Err(err) => Err(err).with_context(|| format!("CNAME lookup failed for {host}")),
        }
    }

    async fn resolve_a(&self, host: &str) -> Result<Vec<IpAddr>> {
        let fqdn = to_fqdn(host);
        match self.resolver.ipv4_lookup(fqdn.as_str()).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::A(a) => Some(IpAddr::V4(a.0)),
                    _ => None,
                })
                .collect()),
            Err(err) if is_no_records(&err) => Ok(Vec::new()),
            Err(err) => Err(err).with_context(|| format!("A record lookup failed for {host}")),
        }
    }

    async fn resolve_txt(&self, name: &str) -> Result<Vec<String>> {
        let fqdn = to_fqdn(name);
        match self.resolver.lookup(fqdn.as_str(), RecordType::TXT).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::TXT(txt) => Some(concatenate_txt_character_strings(txt)),
                    _ => None,
                })
                .collect()),
            Err(err) if is_no_records(&err) => Ok(Vec::new()),
            Err(err) => Err(err).with_context(|| format!("TXT lookup failed for {name}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_character_strings_are_concatenated_with_no_separator() {
        // Construct a single TXT RR whose RDATA is split across two
        // character-strings — the length-driven split SPF sometimes needs.
        // A naive join with a space (or comma) would yield a different,
        // wrong policy string; RFC 1035 §3.3.14 requires bare concatenation.
        let chunk_a = b"v=spf1 include:_spf";
        let chunk_b = b".example.com -all";
        let txt = TXT::from_bytes(vec![chunk_a.as_slice(), chunk_b.as_slice()]);

        assert_eq!(txt.txt_data.len(), 2, "test setup: two character-strings");

        let assembled = concatenate_txt_character_strings(&txt);
        println!("assembled TXT RDATA = {assembled:?}");

        assert_eq!(
            assembled, "v=spf1 include:_spf.example.com -all",
            "character-strings must be concatenated with no added separator"
        );
        assert!(
            !assembled.contains("_spf .example"),
            "a space was inserted between chunks — that is not RFC 1035 §3.3.14"
        );
        assert!(
            !assembled.contains("_spf,.example"),
            "a comma was inserted between chunks — that is not RFC 1035 §3.3.14"
        );

        // Same path resolve_txt uses after a live lookup returns RData::TXT.
        match RData::TXT(txt) {
            RData::TXT(inner) => {
                assert_eq!(
                    concatenate_txt_character_strings(&inner),
                    "v=spf1 include:_spf.example.com -all"
                );
            }
            other => panic!("expected RData::TXT, got {other:?}"),
        }
    }
}
