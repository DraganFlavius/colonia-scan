//! A scan-target client must ignore the system proxy settings.
//!
//! A proxy resolves target names itself, so a client that honoured
//! `HTTP_PROXY` would hand the name to the proxy and the address policy would
//! never see the address that gets connected to. `guarded_client_builder`
//! therefore disables proxies; this test fails if it stops doing so.
//!
//! Environment variables are process-wide and `std::env::set_var` is `unsafe`
//! in edition 2024, so the proxy variables are set on a child process: the
//! test binary runs itself again, filtered to [`child_probe`], with
//! `HTTP_PROXY` pointing at a second mock server that must never be asked.

#![allow(clippy::disallowed_methods)]

use std::process::Command;

use colonia_common::guarded_net::guarded_client_builder;
use colonia_common::net_policy::AddressPolicy;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

const TARGET_ENV: &str = "COLONIA_GUARDED_PROXY_TARGET";

/// Runs only inside the child process: reads the target URL from the
/// environment and fetches it with a guarded client. Without the variable
/// (the normal run) it does nothing.
#[tokio::test]
async fn child_probe() {
    let Ok(url) = std::env::var(TARGET_ENV) else {
        return;
    };
    let client = guarded_client_builder(AddressPolicy::AllowPrivate)
        .build()
        .expect("client");
    let body = client
        .get(&url)
        .send()
        .await
        .expect("the target must be reachable directly")
        .text()
        .await
        .expect("body");
    assert_eq!(body, "target", "the response came from somewhere else");
}

#[tokio::test]
async fn a_guarded_client_does_not_send_target_requests_through_a_system_proxy() {
    let target = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_string("target"))
        .mount(&target)
        .await;
    let proxy = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_string("proxy"))
        .mount(&proxy)
        .await;

    // `localhost` rather than the literal address, so the name goes through
    // the resolver (and, if proxies were honoured, to the proxy).
    let url = format!("http://localhost:{}/", target.address().port());
    let proxy_url = proxy.uri();

    let mut child = Command::new(std::env::current_exe().expect("test binary path"));
    child
        .args(["--exact", "child_probe", "--nocapture", "--test-threads=1"])
        .env(TARGET_ENV, &url)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy");
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        child.env(var, &proxy_url);
    }
    let output = tokio::task::spawn_blocking(move || child.output())
        .await
        .expect("join")
        .expect("spawn child");
    assert!(
        output.status.success(),
        "child failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert_eq!(
        proxy.received_requests().await.unwrap_or_default().len(),
        0,
        "a scan-target request was sent through the system proxy"
    );
    assert_eq!(
        target.received_requests().await.unwrap_or_default().len(),
        1,
        "the target must have been contacted directly, exactly once"
    );
}
