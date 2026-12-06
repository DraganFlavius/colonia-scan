//! The address policy (threat model T-13 / O-03) as seen through the
//! validator's own entry points.
//!
//! Every name used here is in scope by name and resolves to loopback
//! (`localhost`), which is exactly the case the policy exists for: a name the
//! scope token covers, pointing at an address the scanner's machine can reach
//! but the target never should. Under the default policy none of them may
//! connect; under the operator's opt-in all of them do.

#![allow(clippy::disallowed_methods)] // the shared client stands in for the caller's

use std::time::Duration as StdDuration;

use colonia_common::net_policy::AddressPolicy;
use colonia_common::scope::{ScopeToken, generate_dev_keypair};
use colonia_common::timestamp::{Duration, Timestamp};
use colonia_validator::{
    ServiceKind, check_open_redirect, check_tls_health, check_unauthenticated_service,
    scoped_client,
};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

fn token_for(domains: &[&str], policy: AddressPolicy) -> ScopeToken {
    let now = Timestamp::now();
    ScopeToken::sign_new(
        domains.iter().map(|d| (*d).to_string()).collect(),
        now,
        now + Duration::hours(1),
        &generate_dev_keypair(),
    )
    .with_address_policy(policy)
}

/// A loopback server that records what reaches it.
async fn recording_server() -> (MockServer, u16) {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_string("reached"))
        .mount(&server)
        .await;
    let port = server.address().port();
    (server, port)
}

async fn requests_seen(server: &MockServer) -> usize {
    server.received_requests().await.unwrap_or_default().len()
}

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
async fn the_scoped_client_refuses_a_name_that_resolves_to_loopback() {
    let (server, port) = recording_server().await;
    let host = format!("localhost:{port}");
    let url = format!("http://{host}/");

    let strict = token_for(&[&host], AddressPolicy::PublicOnly);
    let client = scoped_client(&strict, StdDuration::from_secs(5)).expect("client");
    let err = client.get(&url).send().await.expect_err("must be refused");
    assert!(chain(&err).contains("address policy"), "{}", chain(&err));
    assert_eq!(requests_seen(&server).await, 0, "no connection may be made");

    let relaxed = token_for(&[&host], AddressPolicy::AllowPrivate);
    let client = scoped_client(&relaxed, StdDuration::from_secs(5)).expect("client");
    let body = client
        .get(&url)
        .send()
        .await
        .expect("opted in")
        .text()
        .await
        .expect("body");
    assert_eq!(body, "reached");
}

#[tokio::test]
async fn the_open_redirect_probe_builds_its_own_client_and_it_obeys_the_policy_too() {
    // `check_open_redirect` cannot use the caller's client (it must not follow
    // redirects), so it builds one. That client is the easy one to forget.
    let (server, port) = recording_server().await;
    let host = format!("localhost:{port}");
    let shared = reqwest::Client::new();

    let strict = token_for(&[&host], AddressPolicy::PublicOnly);
    let err = check_open_redirect(&host, &shared, &strict)
        .await
        .expect_err("must be refused");
    assert!(chain(err.as_ref()).contains("address policy"), "{err:#}");
    assert_eq!(requests_seen(&server).await, 0);

    let relaxed = token_for(&[&host], AddressPolicy::AllowPrivate);
    let found = check_open_redirect(&host, &shared, &relaxed)
        .await
        .expect("opted in");
    assert!(found.is_empty(), "the mock does not redirect");
    assert!(requests_seen(&server).await > 0);
}

#[tokio::test]
async fn the_tls_probe_builds_its_own_clients_and_they_obey_the_policy_too() {
    // Both the validating client and the recovery client are built inside
    // `check_tls_health`. The mock speaks plain HTTP, so under the opt-in the
    // handshake fails for a TLS reason, which is not the policy's.
    let (_server, port) = recording_server().await;
    let host = format!("localhost:{port}");

    let strict = token_for(&[&host], AddressPolicy::PublicOnly);
    let err = check_tls_health(&host, &strict)
        .await
        .expect_err("must be refused");
    assert!(chain(err.as_ref()).contains("address policy"), "{err:#}");

    let relaxed = token_for(&[&host], AddressPolicy::AllowPrivate);
    let err = check_tls_health(&host, &relaxed)
        .await
        .expect_err("plain HTTP is not a TLS handshake");
    assert!(
        !chain(err.as_ref()).contains("address policy"),
        "opted in, the failure must be about TLS: {err:#}"
    );
}

#[tokio::test]
async fn the_raw_tcp_probe_refuses_a_name_that_resolves_to_loopback() {
    let (server, port) = recording_server().await;
    let host = "localhost";

    let strict = token_for(&[host], AddressPolicy::PublicOnly);
    let err = check_unauthenticated_service(host, port, ServiceKind::Redis, &strict)
        .await
        .expect_err("a refused address is an error, not a clean 'closed'");
    assert!(chain(err.as_ref()).contains("address policy"), "{err:#}");
    assert_eq!(requests_seen(&server).await, 0, "nothing may be sent");

    // Opted in, the probe reaches the server; it does not speak Redis, so the
    // result is "no finding", not an error.
    let relaxed = token_for(&[host], AddressPolicy::AllowPrivate);
    let outcome = check_unauthenticated_service(host, port, ServiceKind::Redis, &relaxed)
        .await
        .expect("opted in");
    assert!(outcome.is_none());
}

#[tokio::test]
async fn an_address_literal_in_scope_is_refused_before_any_probe_runs() {
    // Literals are not resolved by the HTTP stack, so they are caught by the
    // scope check every probe starts with.
    let (server, port) = recording_server().await;
    let host = format!("127.0.0.1:{port}");
    let strict = token_for(&[&host], AddressPolicy::PublicOnly);
    let shared = reqwest::Client::new();

    let err = check_open_redirect(&host, &shared, &strict)
        .await
        .expect_err("a loopback literal must be refused");
    assert!(chain(err.as_ref()).contains("address policy"), "{err:#}");
    assert_eq!(requests_seen(&server).await, 0);
}
