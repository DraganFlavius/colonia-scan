//! Address-policy enforcement for outgoing HTTP.
//!
//! [`guarded_client_builder`] is **the** way to start a `reqwest::Client` that
//! talks to a scan target. The builder it returns resolves names through
//! [`GuardedResolver`], which applies the [`AddressPolicy`] to every address a
//! name resolves to and hands the HTTP stack only the permitted ones.
//!
//! # Why this closes DNS rebinding as well
//! The policy is applied to the addresses the connection is then made to, not
//! to a separate earlier lookup. There is no gap between "checked" and "used"
//! for a hostile DNS server to exploit: if the name answers with a private
//! address on the second query, the second query is the one that is checked.
//! Every request, and every redirect hop, resolves through the same resolver.
//!
//! # What it does not cover (see `docs/THREAT_MODEL.md`, T-13)
//! - **Hosts written as an IP address.** The HTTP stack does not resolve those,
//!   so the resolver never sees them. They are checked in
//!   [`crate::scope::assert_in_scope`], which every probe calls first.
//! - **Proxies.** A proxy resolves names itself, so a client that used one
//!   would bypass this resolver. The builder therefore turns system proxies
//!   off: scan targets are reached directly.
//! - **Other programs.** `sqlmap` resolves the target on its own; see the
//!   pre-check in `colonia-prover`.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use thiserror::Error;

use crate::net_policy::{AddressPolicy, AddressRefused};

/// A name lookup, abstracted so the policy can be tested without a network.
pub trait Lookup: Send + Sync + 'static {
    /// The addresses `host` resolves to, in resolver order.
    fn lookup<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>>;
}

/// The operating system's resolver (`getaddrinfo`), run off the async threads.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemLookup;

impl Lookup for SystemLookup {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, 0)).await?;
            Ok(addrs.map(|addr| addr.ip()).collect())
        })
    }
}

/// Why a name could not be resolved to a permitted address.
#[derive(Debug, Error)]
pub enum GuardedResolveError {
    /// The lookup itself failed.
    #[error("DNS lookup for '{host}' failed: {source}")]
    Lookup {
        host: String,
        #[source]
        source: io::Error,
    },
    /// The lookup returned nothing.
    #[error("DNS lookup for '{host}' returned no addresses")]
    NoAddresses { host: String },
    /// Every address the name resolves to is refused by the policy.
    #[error("'{host}' resolves only to addresses the policy refuses. {source}")]
    Refused {
        host: String,
        #[source]
        source: AddressRefused,
    },
}

/// A DNS resolver that only returns addresses the [`AddressPolicy`] permits.
#[derive(Debug)]
pub struct GuardedResolver<L = SystemLookup> {
    policy: AddressPolicy,
    lookup: Arc<L>,
}

impl<L> Clone for GuardedResolver<L> {
    fn clone(&self) -> Self {
        Self {
            policy: self.policy,
            lookup: Arc::clone(&self.lookup),
        }
    }
}

impl GuardedResolver<SystemLookup> {
    /// A resolver over the system lookup.
    pub fn new(policy: AddressPolicy) -> Self {
        Self::with_lookup(policy, SystemLookup)
    }
}

impl<L: Lookup> GuardedResolver<L> {
    /// A resolver over a caller-supplied lookup (used by tests).
    pub fn with_lookup(policy: AddressPolicy, lookup: L) -> Self {
        Self {
            policy,
            lookup: Arc::new(lookup),
        }
    }

    /// Resolves `host` and returns the permitted addresses, in resolver order.
    ///
    /// Refused addresses are dropped (and logged) when others remain; if none
    /// remains the result is [`GuardedResolveError::Refused`].
    pub async fn resolve_checked(&self, host: &str) -> Result<Vec<IpAddr>, GuardedResolveError> {
        let resolved =
            self.lookup
                .lookup(host)
                .await
                .map_err(|source| GuardedResolveError::Lookup {
                    host: host.to_string(),
                    source,
                })?;
        if resolved.is_empty() {
            return Err(GuardedResolveError::NoAddresses {
                host: host.to_string(),
            });
        }
        let total = resolved.len();
        let permitted = self
            .policy
            .filter_resolved(resolved.iter().copied())
            .map_err(|source| {
                tracing::warn!(host, %source, "address policy refused every address");
                GuardedResolveError::Refused {
                    host: host.to_string(),
                    source,
                }
            })?;
        if permitted.len() < total {
            tracing::warn!(
                host,
                dropped = total - permitted.len(),
                "address policy dropped resolved addresses; connecting only to permitted ones"
            );
        }
        Ok(permitted)
    }
}

impl<L: Lookup> Resolve for GuardedResolver<L> {
    fn resolve(&self, name: Name) -> Resolving {
        let this = self.clone();
        Box::pin(async move {
            let host = name.as_str().to_string();
            let ips = this.resolve_checked(&host).await?;
            // Port 0: reqwest substitutes the URL's port (or the scheme's).
            let addrs: Addrs = Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// The one place a client for **scan targets** is started.
///
/// Names resolve through [`GuardedResolver`] under `policy`, and system proxy
/// settings are ignored (a proxy would resolve names itself and bypass the
/// policy). Callers add their own timeout and redirect policy.
#[allow(clippy::disallowed_methods)] // the sanctioned constructor
pub fn guarded_client_builder(policy: AddressPolicy) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .dns_resolver(GuardedResolver::new(policy))
        .no_proxy()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    /// A fixed answer per name; unknown names fail like NXDOMAIN.
    struct Fixed(HashMap<&'static str, Vec<IpAddr>>);

    impl Lookup for Fixed {
        fn lookup<'a>(
            &'a self,
            host: &'a str,
        ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
            Box::pin(async move {
                self.0
                    .get(host)
                    .cloned()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such host"))
            })
        }
    }

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn resolver(policy: AddressPolicy) -> GuardedResolver<Fixed> {
        let mut names = HashMap::new();
        names.insert("public.test", vec![ip(93, 184, 216, 34)]);
        names.insert("internal.test", vec![ip(10, 0, 0, 5)]);
        names.insert("loopback.test", vec![ip(127, 0, 0, 1)]);
        names.insert("metadata.test", vec![ip(169, 254, 169, 254)]);
        names.insert(
            "mixed.test",
            vec![ip(10, 0, 0, 5), ip(93, 184, 216, 34), ip(127, 0, 0, 1)],
        );
        names.insert("empty.test", vec![]);
        GuardedResolver::with_lookup(policy, Fixed(names))
    }

    #[tokio::test]
    async fn a_public_name_resolves() {
        let got = resolver(AddressPolicy::PublicOnly)
            .resolve_checked("public.test")
            .await
            .expect("public address is permitted");
        assert_eq!(got, vec![ip(93, 184, 216, 34)]);
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_an_internal_address_is_refused_by_default() {
        for host in ["internal.test", "loopback.test", "metadata.test"] {
            let err = resolver(AddressPolicy::PublicOnly)
                .resolve_checked(host)
                .await
                .expect_err("must be refused");
            assert!(
                matches!(err, GuardedResolveError::Refused { .. }),
                "{host}: {err}"
            );
            assert!(err.to_string().contains("address policy"), "{host}: {err}");
        }
    }

    #[tokio::test]
    async fn only_permitted_addresses_of_a_mixed_answer_are_returned() {
        // A hostile name answering with a public address next to internal ones:
        // the connection may go to the public one and to nothing else.
        let got = resolver(AddressPolicy::PublicOnly)
            .resolve_checked("mixed.test")
            .await
            .expect("one address is permitted");
        assert_eq!(got, vec![ip(93, 184, 216, 34)]);
    }

    #[tokio::test]
    async fn allow_private_opens_internal_addresses_but_never_metadata() {
        let relaxed = resolver(AddressPolicy::AllowPrivate);
        assert_eq!(
            relaxed
                .resolve_checked("loopback.test")
                .await
                .expect("loopback"),
            vec![ip(127, 0, 0, 1)]
        );
        assert_eq!(
            relaxed.resolve_checked("mixed.test").await.expect("mixed"),
            vec![ip(10, 0, 0, 5), ip(93, 184, 216, 34), ip(127, 0, 0, 1)]
        );
        let err = relaxed
            .resolve_checked("metadata.test")
            .await
            .expect_err("metadata is never permitted");
        assert!(matches!(err, GuardedResolveError::Refused { .. }));
        assert!(err.to_string().contains("never a permitted scan target"));
    }

    #[tokio::test]
    async fn lookup_failures_and_empty_answers_are_distinct_errors() {
        let r = resolver(AddressPolicy::PublicOnly);
        assert!(matches!(
            r.resolve_checked("nxdomain.test").await,
            Err(GuardedResolveError::Lookup { .. })
        ));
        assert!(matches!(
            r.resolve_checked("empty.test").await,
            Err(GuardedResolveError::NoAddresses { .. })
        ));
    }

    /// Walks an error's source chain into one string.
    fn chain(err: &(dyn std::error::Error + 'static)) -> String {
        let mut out = err.to_string();
        let mut cur = err.source();
        while let Some(source) = cur {
            out.push_str(" <- ");
            out.push_str(&source.to_string());
            cur = source.source();
        }
        out
    }

    #[tokio::test]
    async fn a_real_client_cannot_reach_loopback_by_name_unless_the_operator_allows_it() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string("reached"))
            .mount(&server)
            .await;
        let port = server.address().port();
        let url = format!("http://localhost:{port}/");

        // Default policy: `localhost` resolves to loopback, which is refused,
        // and the server never sees a request.
        let strict = guarded_client_builder(AddressPolicy::PublicOnly)
            .build()
            .expect("client");
        let err = strict.get(&url).send().await.expect_err("must be refused");
        assert!(chain(&err).contains("address policy"), "{}", chain(&err));
        assert!(
            server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty(),
            "a refused address must not receive a connection"
        );

        // Operator opt-in: the same request goes through.
        let relaxed = guarded_client_builder(AddressPolicy::AllowPrivate)
            .build()
            .expect("client");
        let body = relaxed
            .get(&url)
            .send()
            .await
            .expect("allowed")
            .text()
            .await
            .expect("body");
        assert_eq!(body, "reached");
    }

    #[tokio::test]
    async fn a_redirect_hop_to_an_internal_name_is_refused_too() {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // The first hop is a literal address, which the HTTP stack does not
        // resolve (that case is `assert_in_scope`'s job); it redirects to a
        // *name* that resolves to loopback, and that hop goes through the
        // resolver.
        let server = MockServer::start().await;
        let port = server.address().port();
        Mock::given(path("/start"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("http://localhost:{port}/next")),
            )
            .mount(&server)
            .await;
        Mock::given(path("/next"))
            .respond_with(ResponseTemplate::new(200).set_body_string("internal"))
            .mount(&server)
            .await;

        let client = guarded_client_builder(AddressPolicy::PublicOnly)
            .build()
            .expect("client");
        let err = client
            .get(format!("http://127.0.0.1:{port}/start"))
            .send()
            .await
            .expect_err("the redirect hop must be refused");
        assert!(chain(&err).contains("address policy"), "{}", chain(&err));
    }
}
