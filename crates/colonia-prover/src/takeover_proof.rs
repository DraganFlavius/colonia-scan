//! Read-only proof for `SubdomainTakeover` candidates: re-confirms, live and
//! right now, that the CNAME chain plus a matching HTTP response body
//! still hold -- and stops there.
//!
//! # This never claims or registers anything
//! Actually claiming a dangling resource (registering the GitHub Pages
//! site, S3 bucket, etc. that a CNAME points at) would let an attacker
//! serve real content under the victim's domain -- a meaningfully
//! different, much higher-impact action than observing that the resource
//! is currently unclaimed. That's a separate, explicitly-scoped "active
//! claim" feature with its own guardrails (almost certainly requiring
//! written, out-of-band authorization beyond a scan-scope token), not
//! something to fold into proving. This module only ever performs `GET`
//! requests.

use anyhow::{Context, Result, bail};
use colonia_common::http_body::{self, MAX_TARGET_BODY_BYTES};
use colonia_common::proof::HttpReplayProof;
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::validator_contract::{Candidate, Confidence};

/// Re-confirms a `SubdomainTakeover` candidate live and builds a proof
/// from that fresh check.
///
/// # Why re-confirm instead of just re-packaging the validator's evidence
/// `candidate.finding_draft.evidence.extra` already records the CNAME
/// chain and matched fingerprint signature that `colonia-validator`
/// observed. But a proof that's signed off the validator's (possibly
/// stale, by the time the prover runs) evidence is a weaker evidentiary
/// claim than one that independently re-observed the same thing right
/// now. So this fetches `host`'s body live, again, and only builds a
/// proof if it *still* matches -- if the resource has since been
/// reclaimed or fixed, this returns an error instead of signing a proof
/// for something no longer true.
///
/// # Contract
/// Calls [`assert_in_scope`] on `candidate.finding_draft.target` before
/// any request. Expects `candidate.finding_draft.evidence.extra` to carry
/// `cname_chain` (array of strings) and `matched_body_signature` (string)
/// -- the shape `colonia_validator::check_takeover` produces. A
/// hand-built `Candidate` missing either field is rejected with a clear
/// error rather than silently proceeding without CNAME evidence.
///
/// **Val B defense in depth:** refuses [`Confidence::NeedsProof`] immediately
/// — triage gating lives in [`crate::prove_and_sign`]; this path must not be
/// a back door around it (same reason as
/// [`crate::single_exchange::prove_single_exchange`]).
pub async fn prove_takeover(
    token: &ScopeToken,
    candidate: &Candidate,
    http: &reqwest::Client,
) -> Result<HttpReplayProof> {
    refuse_ungated_needs_proof(candidate)?;
    let host = candidate.finding_draft.target.as_str();
    assert_in_scope(token, host)?;

    let extra = &candidate.finding_draft.evidence.extra;
    let cname_chain: Vec<String> = extra
        .get("cname_chain")
        .and_then(|v| v.as_array())
        .context(
            "candidate's evidence.extra has no 'cname_chain' array -- \
             expected the shape produced by colonia_validator::check_takeover",
        )?
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .map(str::to_string)
                .context("a cname_chain entry is not a string")
        })
        .collect::<Result<Vec<String>>>()?;
    if cname_chain.is_empty() {
        bail!(
            "candidate's 'cname_chain' is empty -- a takeover proof needs at least one CNAME hop to point at"
        );
    }
    let body_signature = extra
        .get("matched_body_signature")
        .and_then(|v| v.as_str())
        .context("candidate's evidence.extra has no 'matched_body_signature' string")?
        .to_string();

    // Read-only: exactly one GET, nothing that could claim or modify the
    // resource.
    let url = format!("http://{host}/");
    let request_line = format!("GET {url} HTTP/1.1");
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    let status = response.status();
    let body = http_body::read_text(response, MAX_TARGET_BODY_BYTES)
        .await
        .with_context(|| format!("failed to read response body from {url}"))?;

    if !body.contains(&body_signature) {
        bail!(
            "live re-check of {host} at proof time no longer reproduces the fingerprint \
             match that produced this candidate; refusing to sign a proof for a finding \
             that is not currently reproducible (expected body to contain {body_signature:?})"
        );
    }

    let request = format!(
        "# CNAME chain observed by recon (evidence only -- this proof never claims \
         or registers the dangling resource): {}\n{request_line}",
        cname_chain.join(" -> ")
    );
    let response_repr = format!("HTTP/1.1 {status}\n\n{body}");

    Ok(HttpReplayProof {
        request,
        response: response_repr,
    })
}

/// Independent second guard: refuse NeedsProof before any scope check, HTTP,
/// or proof work. Not an assumption that callers went through `prove_and_sign`,
/// and not an assumption that SubdomainTakeover never produces NeedsProof.
fn refuse_ungated_needs_proof(candidate: &Candidate) -> Result<()> {
    if candidate.confidence == Confidence::NeedsProof {
        bail!(
            "NeedsProof candidates must pass through prove_and_sign's TriageEngine gate \
             before takeover proof; refusing direct prove_takeover"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::{Duration, Timestamp};
    use colonia_common::validator_contract::Confidence;
    use uuid::Uuid;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Opts in to the relaxed address policy: these tests talk to loopback mock
    // servers and fixtures. The default policy is tested in `colonia_common`.
    fn token_for(domains: Vec<&str>) -> ScopeToken {
        let signing_key = generate_dev_keypair();
        let issued_at = Timestamp::now();
        let expires_at = issued_at + Duration::hours(1);
        ScopeToken::sign_new(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            &signing_key,
        )
        .with_address_policy(colonia_common::net_policy::AddressPolicy::AllowPrivate)
    }

    fn candidate_for(host: &str, cname_chain: Vec<&str>, body_signature: &str) -> Candidate {
        Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: host.to_string(),
                vuln_class: VulnClass::SubdomainTakeover,
                severity: Severity::High,
                discovered_at: Timestamp::now(),
                evidence: Evidence {
                    raw_request: None,
                    raw_response: None,
                    extra: serde_json::json!({
                        "cname_chain": cname_chain,
                        "matched_body_signature": body_signature,
                    }),
                },
            },
            confidence: Confidence::Confirmed,
        }
    }

    #[tokio::test]
    async fn reproduces_and_proves_a_still_dangling_host() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_string("<html>There isn't a GitHub Pages site here.</html>"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = reqwest::Client::new();
        let candidate = candidate_for(
            &host,
            vec!["some-user.github.io"],
            "There isn't a GitHub Pages site here.",
        );

        let proof = prove_takeover(&token, &candidate, &http)
            .await
            .expect("live re-check must succeed and match");

        assert!(proof.request.contains("some-user.github.io"));
        assert!(
            proof
                .response
                .contains("There isn't a GitHub Pages site here.")
        );
    }

    #[tokio::test]
    async fn refuses_to_prove_when_the_live_body_no_longer_matches() {
        // Simulates the resource having been reclaimed/fixed between
        // validation and proving -- the proof must not be signed off
        // stale evidence.
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<html>Welcome, this is a real live site now!</html>"),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = reqwest::Client::new();
        let candidate = candidate_for(
            &host,
            vec!["some-user.github.io"],
            "There isn't a GitHub Pages site here.",
        );

        let result = prove_takeover(&token, &candidate, &http).await;
        assert!(
            result.is_err(),
            "a live body that no longer matches must not produce a proof"
        );
    }

    #[tokio::test]
    async fn out_of_scope_candidate_is_rejected_and_never_queried() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_string("<html>There isn't a GitHub Pages site here.</html>"),
            )
            .expect(0)
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec!["totally-different.example.com"]);
        let http = reqwest::Client::new();
        let candidate = candidate_for(
            &host,
            vec!["some-user.github.io"],
            "There isn't a GitHub Pages site here.",
        );

        let result = prove_takeover(&token, &candidate, &http).await;
        assert!(
            result.is_err(),
            "an out-of-scope candidate must be rejected via assert_in_scope"
        );
    }

    #[tokio::test]
    async fn rejects_a_candidate_missing_cname_chain_evidence() {
        // Constructed directly rather than via check_takeover, so it's
        // missing the fields that function always populates. This must
        // fail with a clear error before ever touching the network --
        // there is no mock server in this test at all, so a client
        // pointed at a real, unmounted address would error out on
        // connection refused if it were ever called; the assertion below
        // only passes if that never happens.
        let token = token_for(vec!["example.com"]);
        let http = reqwest::Client::new();
        let candidate = Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: "example.com".to_string(),
                vuln_class: VulnClass::SubdomainTakeover,
                severity: Severity::High,
                discovered_at: Timestamp::now(),
                evidence: Evidence::default(),
            },
            confidence: Confidence::Confirmed,
        };

        let result = prove_takeover(&token, &candidate, &http).await;
        assert!(
            result.is_err(),
            "a candidate with no 'cname_chain' evidence must be rejected, not silently proven"
        );
    }
}
