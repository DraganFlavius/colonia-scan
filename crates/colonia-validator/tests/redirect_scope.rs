//! Regression tests for the redirect scope bypass.
//!
//! Before `scoped_client`, `colonia run` built a plain `reqwest::Client`. A
//! probe scope-checked the host it was about to contact, but the client then
//! followed up to ten redirects on its own, so an in-scope host answering
//! `302 Location: http://elsewhere/` made the scanner contact `elsewhere`, a
//! host no scope check ever saw. These tests pin the fixed behaviour: every
//! redirect hop is held to the same `ScopeToken` as the first request.

use std::time::Duration as StdDuration;

use colonia_common::scope::{ScopeToken, generate_dev_keypair};
use colonia_common::timestamp::{Duration, Timestamp};
use colonia_validator::{
    DEFAULT_PATH_FINGERPRINTS, MAX_REDIRECTS, check_known_paths, scoped_client,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// Opts in to the relaxed address policy: these tests talk to loopback mock
// servers and fixtures. The default policy is tested in `colonia_common`.
fn token_for(domains: Vec<String>) -> ScopeToken {
    let now = Timestamp::now();
    ScopeToken::sign_new(
        domains,
        now,
        now + Duration::hours(1),
        &generate_dev_keypair(),
    )
    .with_address_policy(colonia_common::net_policy::AddressPolicy::AllowPrivate)
}

fn expired_token_for(domains: Vec<String>) -> ScopeToken {
    let now = Timestamp::now();
    ScopeToken::sign_new(
        domains,
        now - Duration::hours(2),
        now - Duration::hours(1),
        &generate_dev_keypair(),
    )
}

fn client_for(token: &ScopeToken) -> reqwest::Client {
    scoped_client(token, StdDuration::from_secs(10)).expect("client builds")
}

async fn redirecting_to(location: String) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", location))
        .mount(&server)
        .await;
    server
}

async fn serving(body: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body.to_owned()))
        .mount(&server)
        .await;
    server
}

/// The original proof of concept, now a guard: a probe against an in-scope
/// host must not make the scanner contact a host outside the token.
#[tokio::test]
async fn probe_does_not_follow_a_redirect_out_of_scope() {
    let out_of_scope = serving("SECRET_KEY=abc").await;
    let in_scope = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.env"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("Location", format!("{}/.env", out_of_scope.uri())),
        )
        .mount(&in_scope)
        .await;

    let host = in_scope.address().to_string();
    let token = token_for(vec![host.clone()]); // only the first server is authorized
    let http = client_for(&token);

    let _ = check_known_paths(&host, &http, &token, DEFAULT_PATH_FINGERPRINTS).await;

    let hits = out_of_scope.received_requests().await.unwrap().len();
    assert_eq!(
        hits, 0,
        "scanner sent {hits} request(s) to a host outside the scope token"
    );
}

/// A refused hop is not an error: the caller gets the 3xx itself, so a probe
/// reports "this host redirects elsewhere" instead of aborting the check.
#[tokio::test]
async fn out_of_scope_redirect_is_returned_as_the_3xx_response() {
    let out_of_scope = serving("elsewhere").await;
    let in_scope = redirecting_to(format!("{}/", out_of_scope.uri())).await;
    let token = token_for(vec![in_scope.address().to_string()]);

    let response = client_for(&token)
        .get(format!("http://{}/", in_scope.address()))
        .send()
        .await
        .expect("a refused redirect hop is not an error");

    assert_eq!(response.status().as_u16(), 302);
    assert!(out_of_scope.received_requests().await.unwrap().is_empty());
}

/// Scope is `host:port`. A token that authorizes one port of a host does not
/// authorize another port of the same host.
#[tokio::test]
async fn redirect_to_an_unlisted_port_of_the_same_host_is_not_followed() {
    let other_port = serving("other port").await;
    let in_scope = redirecting_to(format!("{}/", other_port.uri())).await;
    // Same host (127.0.0.1), but only the first server's port is listed.
    let token = token_for(vec![in_scope.address().to_string()]);

    let response = client_for(&token)
        .get(format!("http://{}/", in_scope.address()))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status().as_u16(), 302);
    assert!(other_port.received_requests().await.unwrap().is_empty());
}

/// Legitimate redirects keep working: when the destination is covered by the
/// token the client follows it, as `response_hygiene` relies on for
/// http-to-https upgrades.
#[tokio::test]
async fn redirect_to_an_in_scope_host_is_followed() {
    let destination = serving("landed").await;
    let in_scope = redirecting_to(format!("{}/", destination.uri())).await;
    let token = token_for(vec![
        in_scope.address().to_string(),
        destination.address().to_string(),
    ]);

    let response = client_for(&token)
        .get(format!("http://{}/", in_scope.address()))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.text().await.unwrap(), "landed");
    assert_eq!(destination.received_requests().await.unwrap().len(), 1);
}

/// An expired token authorizes nothing, redirect hops included. The first
/// request here is deliberately unchecked (a bare `client.get`) so the only
/// thing that can stop the second hop is the redirect policy itself.
#[tokio::test]
async fn expired_token_follows_no_redirects() {
    let destination = serving("landed").await;
    let in_scope = redirecting_to(format!("{}/", destination.uri())).await;
    let token = expired_token_for(vec![
        in_scope.address().to_string(),
        destination.address().to_string(),
    ]);

    let response = client_for(&token)
        .get(format!("http://{}/", in_scope.address()))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status().as_u16(), 302);
    assert!(destination.received_requests().await.unwrap().is_empty());
}

/// Redirect loops still terminate: an in-scope host redirecting to itself is
/// cut off at `MAX_REDIRECTS` hops with an error, not followed forever.
#[tokio::test]
async fn redirect_loop_is_cut_off_at_the_hop_limit() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", format!("{}/loop", server.uri())),
        )
        .mount(&server)
        .await;
    let token = token_for(vec![server.address().to_string()]);

    let result = client_for(&token)
        .get(format!("http://{}/", server.address()))
        .send()
        .await;

    assert!(
        result.is_err(),
        "an endless redirect loop must end in an error"
    );
    let hits = server.received_requests().await.unwrap().len();
    assert_eq!(
        hits,
        MAX_REDIRECTS + 1,
        "one initial request plus {MAX_REDIRECTS} followed hops"
    );
}
