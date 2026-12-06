//! Single-exchange proofs for Milestone 2 and Milestone 3 `VulnClass` variants.
//!
//! Unlike the multi-step git object walk, each of these mechanisms is
//! proven by **one** live confirming exchange re-issued at proof time —
//! the same discipline as [`crate::takeover_proof`]: never sign off the
//! validator's (possibly stale) capture alone.
//!
//! # Classify the exchange you sign
//! For CORS, open-redirect, known-path, XSS, and SSTI the prover issues
//! **one** confirming request, runs the validator's shared detection
//! predicate on **that** response, and only then packages those same
//! request/response bytes as [`HttpReplayProof`]. It must not re-run a
//! full multi-probe checker and then sign a different capture.
//!
//! # HTTP vs raw evidence
//! - Response hygiene, known-path, XSS, SSTI → [`HttpReplayProof`].
//! - DNS hygiene, TLS health, unauthenticated services, **version-banner /
//!   CVE attribution** → [`RawExchangeProof`] (banner is header evidence;
//!   CVE IDs are scan-time attribution — not HTTP-body replay material).
//!   (see `colonia_common::proof` for why `HttpReplayProof` would be a lie).

use anyhow::{Context, Result, bail};
use colonia_common::artifact::SignedArtifact;
use colonia_common::finding::{Finding, VulnClass};
use colonia_common::http_body::{self, MAX_TARGET_BODY_BYTES};
use colonia_common::proof::{HttpReplayProof, Proof, RawExchangeProof};
use colonia_common::recon_contract::DnsResolve;
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::timestamp::Timestamp;
use colonia_common::validator_contract::{Candidate, Confidence};
use colonia_validator::{
    CORS_PROBE_ORIGIN, DEFAULT_PATH_FINGERPRINTS, OPEN_REDIRECT_PROBE_URL, ServiceKind,
    check_cookie_flags, check_dns_hygiene, check_response_hygiene, check_security_headers,
    check_unauthenticated_service, cors_reflected_origin_with_credentials, evaluate_tls_health,
    evaluated_at_injection_point, observe_tls_handshake, open_redirect_probe_url,
    parse_server_banner, percent_encode_query_component, unescaped_marker_reflected,
};
use ed25519_dalek::SigningKey;
use reqwest::header::HeaderMap;
use reqwest::{Client, StatusCode};

/// Re-issues the single confirming exchange for a Milestone 2 candidate,
/// packages it as the appropriate [`Proof`], and signs a [`SignedArtifact`].
///
/// `assert_in_scope` runs before any network I/O. The validator's stored
/// evidence is used only as a **hint** for what to re-check (path, probe
/// origin, DNS reason, …) — confirmation must succeed live or this returns
/// `Err` rather than signing a stale finding.
///
/// # DNS
/// `WeakDnsHygiene` needs a [`DnsResolve`]. Call
/// [`prove_single_exchange_with_dns`] when you have one (tests: `FakeDnsResolve`;
/// production: `colonia_recon::HickoryResolve`). This entry point refuses
/// DNS classes so a missing resolver cannot silently skip re-confirmation.
///
/// **Val B defense in depth:** refuses [`Confidence::NeedsProof`] immediately
/// — triage gating lives in [`crate::prove_and_sign`]; this path must not be
/// a back door around it.
pub async fn prove_single_exchange(
    candidate: &Candidate,
    http: &Client,
    token: &ScopeToken,
    signing_key: &SigningKey,
) -> Result<SignedArtifact> {
    refuse_ungated_needs_proof(candidate)?;

    match candidate.finding_draft.vuln_class {
        VulnClass::WeakDnsHygiene => bail!(
            "WeakDnsHygiene requires a DnsResolve — call prove_single_exchange_with_dns \
             (production: HickoryResolve; tests: FakeDnsResolve)"
        ),
        _ => prove_single_exchange_inner(candidate, http, token, signing_key, None).await,
    }
}

/// Like [`prove_single_exchange`], but accepts a [`DnsResolve`] so
/// `WeakDnsHygiene` can be re-confirmed without depending on live system DNS
/// in tests.
///
/// Same NeedsProof refusal as [`prove_single_exchange`] (independent of
/// [`crate::prove_and_sign`]).
pub async fn prove_single_exchange_with_dns(
    candidate: &Candidate,
    http: &Client,
    token: &ScopeToken,
    signing_key: &SigningKey,
    dns: &dyn DnsResolve,
) -> Result<SignedArtifact> {
    refuse_ungated_needs_proof(candidate)?;
    prove_single_exchange_inner(candidate, http, token, signing_key, Some(dns)).await
}

/// Independent second guard: refuse NeedsProof before any scope check, HTTP,
/// or proof work. Not an assumption that callers went through `prove_and_sign`.
fn refuse_ungated_needs_proof(candidate: &Candidate) -> Result<()> {
    if candidate.confidence == Confidence::NeedsProof {
        bail!(
            "NeedsProof candidates must pass through prove_and_sign's TriageEngine gate \
             before single-exchange proof; refusing direct prove_single_exchange"
        );
    }
    Ok(())
}

async fn prove_single_exchange_inner(
    candidate: &Candidate,
    http: &Client,
    token: &ScopeToken,
    signing_key: &SigningKey,
    dns: Option<&dyn DnsResolve>,
) -> Result<SignedArtifact> {
    // Belt-and-suspenders: same NeedsProof refusal if a future caller reaches
    // inner without the public entry-point check.
    refuse_ungated_needs_proof(candidate)?;

    let target = candidate.finding_draft.target.as_str();
    // Scope the host the validator scoped. Unauth findings use `host:port` as
    // target but scoped the bare host — strip a trailing `:port` for that
    // class only (mirrors unauth_services).
    let scope_host = match candidate.finding_draft.vuln_class {
        VulnClass::UnauthenticatedNetworkService => bare_host(target),
        _ => target,
    };
    assert_in_scope(token, scope_host)?;

    // VulnerableSoftwareVersion may annotate the finding (CVE timing label)
    // before signing — handled as its own return path below.
    if candidate.finding_draft.vuln_class == VulnClass::VulnerableSoftwareVersion {
        let (proof, finding) = prove_vulnerable_software_version(candidate, http, token).await?;
        return Ok(SignedArtifact::sign(finding, &proof, signing_key));
    }

    let proof: Box<dyn Proof> = match candidate.finding_draft.vuln_class {
        VulnClass::MissingSecurityHeaders
        | VulnClass::InsecureCookie
        | VulnClass::ClickjackingExposure => {
            Box::new(prove_hygiene_root_get(candidate, http, token).await?)
        }
        VulnClass::CorsMisconfiguration => Box::new(prove_cors(candidate, http, token).await?),
        VulnClass::OpenRedirect => Box::new(prove_open_redirect(candidate, http, token).await?),
        VulnClass::ExposedSecretFile
        | VulnClass::ExposedBackupFile
        | VulnClass::ExposedAdminPanel
        | VulnClass::ExposedApiDocumentation
        | VulnClass::DirectoryListingEnabled => {
            Box::new(prove_known_path(candidate, http, token).await?)
        }
        VulnClass::WeakDnsHygiene => {
            let dns = dns.context("internal: WeakDnsHygiene reached without DnsResolve")?;
            Box::new(prove_dns_hygiene(candidate, dns, token).await?)
        }
        VulnClass::WeakTlsConfiguration => Box::new(prove_tls_health(candidate, token).await?),
        VulnClass::UnauthenticatedNetworkService => {
            Box::new(prove_unauth_service(candidate, token).await?)
        }
        VulnClass::ReflectedXss => Box::new(prove_reflected_xss(candidate, http, token).await?),
        VulnClass::ServerSideTemplateInjection => {
            Box::new(prove_ssti(candidate, http, token).await?)
        }
        other => bail!(
            "prove_single_exchange does not handle VulnClass::{other:?} \
             (use the Milestone 1 git/takeover paths)"
        ),
    };

    Ok(SignedArtifact::sign(
        candidate.finding_draft.clone(),
        proof.as_ref(),
        signing_key,
    ))
}

async fn prove_hygiene_root_get(
    candidate: &Candidate,
    http: &Client,
    token: &ScopeToken,
) -> Result<HttpReplayProof> {
    let host = candidate.finding_draft.target.as_str();
    // Re-run the same validator path so classification stays authoritative.
    let live = check_response_hygiene(host, http, token).await?;
    let still = live.iter().any(|c| {
        c.finding_draft.vuln_class == candidate.finding_draft.vuln_class
            && same_hygiene_identity(candidate, c)
    });
    if !still {
        // Also accept cookie/header findings produced only via the shared GET
        // when check_response_hygiene returns them under the same class.
        bail!(
            "live re-check of response hygiene on {host} no longer reproduces \
             {:?}; refusing to sign stale evidence",
            candidate.finding_draft.vuln_class
        );
    }

    let url = format!("http://{host}/");
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    // Belt-and-suspenders: re-classify this exact response.
    let from_headers = check_security_headers(&response);
    let from_cookies = check_cookie_flags(&response);
    let confirmed = from_headers
        .iter()
        .chain(from_cookies.iter())
        .any(|c| c.finding_draft.vuln_class == candidate.finding_draft.vuln_class);
    if !confirmed {
        bail!(
            "live GET {url} no longer classifies as {:?}; refusing to sign",
            candidate.finding_draft.vuln_class
        );
    }

    let status = response.status();
    let headers = response.headers().clone();
    let body = http_body::read_text(response, MAX_TARGET_BODY_BYTES)
        .await
        .with_context(|| format!("failed to read body from {url}"))?;

    Ok(HttpReplayProof {
        request: format!("GET {url} HTTP/1.1"),
        response: format_http_exchange(status, &headers, &truncate_body(&body, 2048)),
    })
}

fn same_hygiene_identity(expected: &Candidate, live: &Candidate) -> bool {
    match expected.finding_draft.vuln_class {
        VulnClass::InsecureCookie => {
            expected.finding_draft.evidence.extra.get("cookie_name")
                == live.finding_draft.evidence.extra.get("cookie_name")
        }
        _ => true,
    }
}

async fn prove_cors(
    candidate: &Candidate,
    http: &Client,
    _token: &ScopeToken,
) -> Result<HttpReplayProof> {
    let host = candidate.finding_draft.target.as_str();
    // Single exchange: classify THIS response, then sign the same bytes.
    let url = format!("http://{host}/cors");
    let response = http
        .get(&url)
        .header(reqwest::header::ORIGIN, CORS_PROBE_ORIGIN)
        .send()
        .await
        .with_context(|| format!("GET {url} (CORS proof) failed"))?;
    let status = response.status();
    let headers = response.headers().clone();

    let acao = header_value(&headers, "access-control-allow-origin");
    let acac = header_value(&headers, "access-control-allow-credentials");
    if !cors_reflected_origin_with_credentials(acao.as_deref(), acac.as_deref()) {
        bail!(
            "live CORS exchange on {host} no longer confirms reflected Origin+credentials; \
             refusing to sign"
        );
    }

    Ok(HttpReplayProof {
        request: format!("GET {url} HTTP/1.1\nOrigin: {CORS_PROBE_ORIGIN}"),
        response: format!(
            "HTTP/1.1 {status}\naccess-control-allow-origin: {}\naccess-control-allow-credentials: {}\n",
            acao.as_deref().unwrap_or(""),
            acac.as_deref().unwrap_or(""),
        ),
    })
}

async fn prove_open_redirect(
    candidate: &Candidate,
    _http: &Client,
    token: &ScopeToken,
) -> Result<HttpReplayProof> {
    let host = candidate.finding_draft.target.as_str();
    let param = candidate
        .finding_draft
        .evidence
        .extra
        .get("parameter")
        .and_then(|v| v.as_str())
        .unwrap_or("url");

    // Single exchange: classify THIS Location, then sign the same bytes.
    // URL must be byte-identical to check_open_redirect's probe for this param.
    // Own client (it must not follow redirects), but built from the guarded
    // constructor so it obeys the same address policy as every scan client.
    let no_follow = colonia_common::guarded_net::guarded_client_builder(token.address_policy())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build no-follow client for open-redirect proof")?;
    let url = open_redirect_probe_url(host, param);
    let response = no_follow
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} (open-redirect proof) failed"))?;
    let status = response.status();
    let location = header_value(response.headers(), "location");
    if location.as_deref() != Some(OPEN_REDIRECT_PROBE_URL) {
        bail!(
            "live open-redirect exchange on {host} no longer confirms Location == probe URL; \
             refusing to sign (got {location:?})"
        );
    }

    Ok(HttpReplayProof {
        request: format!("GET {url} HTTP/1.1"),
        response: format!(
            "HTTP/1.1 {status}\nlocation: {}\n",
            location.as_deref().unwrap_or("")
        ),
    })
}

async fn prove_known_path(
    candidate: &Candidate,
    http: &Client,
    _token: &ScopeToken,
) -> Result<HttpReplayProof> {
    let host = candidate.finding_draft.target.as_str();
    let path = candidate
        .finding_draft
        .evidence
        .extra
        .get("path")
        .and_then(|v| v.as_str())
        .context("known-path candidate missing evidence.extra.path")?;

    let fp = DEFAULT_PATH_FINGERPRINTS
        .iter()
        .find(|fp| fp.path == path)
        .with_context(|| format!("no DEFAULT_PATH_FINGERPRINTS entry for path {path}"))?;
    if fp.vuln_class != candidate.finding_draft.vuln_class {
        bail!(
            "candidate VulnClass::{:?} does not match fingerprint {} ({:?})",
            candidate.finding_draft.vuln_class,
            path,
            fp.vuln_class
        );
    }

    // Single exchange: classify THIS body, then sign the same bytes.
    let url = format!("http://{host}{path}");
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = http_body::read_bytes(response, MAX_TARGET_BODY_BYTES)
        .await
        .with_context(|| format!("failed to read body from {url}"))?;
    let status_ok = fp.http_status.is_none_or(|expected| status == expected);
    if !status_ok || !fp.matches_bytes(&body) {
        bail!(
            "live known-path exchange of {host}{path} no longer confirms {:?}; refusing to sign",
            candidate.finding_draft.vuln_class
        );
    }

    let body_text = String::from_utf8_lossy(&body);
    Ok(HttpReplayProof {
        request: format!("GET {url} HTTP/1.1"),
        response: format_http_exchange(
            StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            &headers,
            &truncate_body(&body_text, 4096),
        ),
    })
}

async fn prove_reflected_xss(
    candidate: &Candidate,
    http: &Client,
    _token: &ScopeToken,
) -> Result<HttpReplayProof> {
    let host = candidate.finding_draft.target.as_str();
    let extra = &candidate.finding_draft.evidence.extra;
    let marker = extra
        .get("marker")
        .and_then(|v| v.as_str())
        .context("XSS candidate missing evidence.extra.marker")?;
    let path = extra
        .get("path")
        .and_then(|v| v.as_str())
        .context("XSS candidate missing evidence.extra.path")?;
    let param = extra
        .get("parameter")
        .and_then(|v| v.as_str())
        .context("XSS candidate missing evidence.extra.parameter")?;

    // Reconstruct the same probe URI the detector classified (shared encoder).
    let url = format!(
        "http://{host}{path}?{param}={}",
        percent_encode_query_component(marker)
    );

    // Single exchange: classify THIS body, then sign the same bytes.
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} (XSS proof) failed"))?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = http_body::read_text(response, MAX_TARGET_BODY_BYTES)
        .await
        .with_context(|| format!("failed to read XSS proof body from {url}"))?;
    if !unescaped_marker_reflected(&body, marker) {
        bail!(
            "live XSS exchange on {host} no longer reflects the unescaped marker; refusing to sign"
        );
    }

    Ok(HttpReplayProof {
        request: format!("GET {url} HTTP/1.1"),
        response: format_http_exchange(status, &headers, &truncate_body(&body, 4096)),
    })
}

async fn prove_ssti(
    candidate: &Candidate,
    http: &Client,
    _token: &ScopeToken,
) -> Result<HttpReplayProof> {
    let host = candidate.finding_draft.target.as_str();
    let extra = &candidate.finding_draft.evidence.extra;
    let path = extra
        .get("path")
        .and_then(|v| v.as_str())
        .context("SSTI candidate missing evidence.extra.path")?;
    let param = extra
        .get("parameter")
        .and_then(|v| v.as_str())
        .context("SSTI candidate missing evidence.extra.parameter")?;
    let wrapped = extra
        .get("wrapped_marker")
        .and_then(|v| v.as_str())
        .context("SSTI candidate missing evidence.extra.wrapped_marker")?;
    let canary_left = extra
        .get("canary_left")
        .and_then(|v| v.as_str())
        .context("SSTI candidate missing evidence.extra.canary_left")?;
    let canary_right = extra
        .get("canary_right")
        .and_then(|v| v.as_str())
        .context("SSTI candidate missing evidence.extra.canary_right")?;

    // Re-issue the exact wrapped marker from detection (same canaries).
    let url = format!(
        "http://{host}{path}?{param}={}",
        percent_encode_query_component(wrapped)
    );

    // Single exchange: classify THIS body, then sign the same bytes.
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} (SSTI proof) failed"))?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = http_body::read_text(response, MAX_TARGET_BODY_BYTES)
        .await
        .with_context(|| format!("failed to read SSTI proof body from {url}"))?;
    if !evaluated_at_injection_point(&body, canary_left, canary_right) {
        bail!(
            "live SSTI exchange on {host} no longer evaluates arithmetic at the injection point; \
             refusing to sign"
        );
    }

    Ok(HttpReplayProof {
        request: format!("GET {url} HTTP/1.1"),
        response: format_http_exchange(status, &headers, &truncate_body(&body, 4096)),
    })
}

/// Prove [`VulnClass::VulnerableSoftwareVersion`] by re-capturing the live
/// `Server:` banner and binding it to the CVE attribution recorded at
/// detection time.
///
/// # Evidentiary boundary (honest — do not paper over)
/// Re-fetching the banner only proves the **banner is still present** and
/// still parses to the same product+version the detector recorded. It does
/// **not** re-verify that those CVE ID(s) still apply in any external
/// database (NVD, OSV, or even this crate's curated table): advisory corpora
/// change independently of what a host advertises today.
///
/// The signed artifact therefore carries:
/// - **Live proof bytes** ([`RawExchangeProof`], kind `"raw-exchange"`): the
///   re-confirmed `Server:` header from this proof-time GET. This is
///   deliberately **not** [`HttpReplayProof`]: the confirming signal is a
///   response header, and `colonia-verify --replay` only compares live HTTP
///   **bodies** against recorded evidence — a headers-only capture would
///   produce a misleading DRIFT/FAIL. `"raw-exchange"` reuses the existing
///   clean `--replay` refusal for non-`http-replay` kinds.
/// - **Finding `evidence.extra`**: `cve_ids`, `source`, and
///   `cve_match_timing = "matched_at_detection"` — clearly labeled as the
///   scan-time match, not a live re-validation.
///
/// Consumers must not read this proof as "CVE X was re-confirmed against a
/// live vulnerability feed at proof time."
async fn prove_vulnerable_software_version(
    candidate: &Candidate,
    http: &Client,
    _token: &ScopeToken,
) -> Result<(RawExchangeProof, Finding)> {
    let host = candidate.finding_draft.target.as_str();
    let extra = &candidate.finding_draft.evidence.extra;
    let expected_banner = extra
        .get("banner")
        .and_then(|v| v.as_str())
        .context("version-banner candidate missing evidence.extra.banner")?;
    let expected_product = extra
        .get("product")
        .and_then(|v| v.as_str())
        .context("version-banner candidate missing evidence.extra.product")?;
    let expected_version = extra
        .get("version")
        .and_then(|v| v.as_str())
        .context("version-banner candidate missing evidence.extra.version")?;
    let cve_ids = extra
        .get("cve_ids")
        .cloned()
        .context("version-banner candidate missing evidence.extra.cve_ids")?;
    let source = extra
        .get("source")
        .and_then(|v| v.as_str())
        .context("version-banner candidate missing evidence.extra.source")?
        .to_string();

    // Single exchange: classify THIS Server: header, then sign the same bytes.
    let url = format!("http://{host}/");
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} (version-banner proof) failed"))?;
    let status = response.status();
    let headers = response.headers().clone();
    let live_banner = header_value(&headers, "server")
        .context("live version-banner proof response missing Server: header; refusing to sign")?;

    let parsed = parse_server_banner(&live_banner).with_context(|| {
        format!("live Server: {live_banner:?} is not a parseable product/version banner")
    })?;
    if live_banner != expected_banner
        || parsed.product != expected_product
        || parsed.version != expected_version
    {
        bail!(
            "live Server: banner on {host} no longer matches detection-time capture \
             (live={live_banner:?}, expected={expected_banner:?}); refusing to sign"
        );
    }

    let proof = RawExchangeProof::from_utf8_exchange(
        format!("GET {url} HTTP/1.1"),
        format!("HTTP/1.1 {status}\nServer: {live_banner}\n"),
    );

    let mut finding = candidate.finding_draft.clone();
    let mut annotated = finding.evidence.extra.clone();
    if let Some(obj) = annotated.as_object_mut() {
        obj.insert(
            "cve_match_timing".into(),
            serde_json::json!("matched_at_detection"),
        );
        obj.insert("proof_live_banner".into(), serde_json::json!(live_banner));
        obj.insert("cve_ids".into(), cve_ids);
        obj.insert("source".into(), serde_json::json!(source));
        obj.insert(
            "proof_banner_note".into(),
            serde_json::json!(
                "Server: re-confirmed live at proof time; CVE IDs/source are scan-time attribution only"
            ),
        );
    }
    finding.evidence.extra = annotated;
    finding.evidence.raw_request = Some(format!("GET {url}"));
    finding.evidence.raw_response = Some(format!("HTTP {status}\nServer: {live_banner}"));

    Ok((proof, finding))
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

async fn prove_dns_hygiene(
    candidate: &Candidate,
    dns: &dyn DnsResolve,
    token: &ScopeToken,
) -> Result<RawExchangeProof> {
    let domain = candidate.finding_draft.target.as_str();
    let reason = candidate
        .finding_draft
        .evidence
        .extra
        .get("reason")
        .and_then(|v| v.as_str())
        .context("DNS hygiene candidate missing evidence.extra.reason")?;
    let queried_name = candidate
        .finding_draft
        .evidence
        .extra
        .get("queried_name")
        .and_then(|v| v.as_str())
        .unwrap_or(domain);

    let live = check_dns_hygiene(domain, dns, token).await?;
    let still = live.iter().any(|c| {
        c.finding_draft
            .evidence
            .extra
            .get("reason")
            .and_then(|v| v.as_str())
            == Some(reason)
    });
    if !still {
        bail!(
            "live DNS hygiene re-check of {domain} no longer confirms reason={reason}; refusing to sign"
        );
    }

    let txts = dns
        .resolve_txt(queried_name)
        .await
        .with_context(|| format!("TXT lookup for {queried_name} failed"))?;

    Ok(RawExchangeProof::from_utf8_exchange(
        format!("DNS TXT {queried_name} (reason={reason})"),
        if txts.is_empty() {
            "(no TXT records)".to_string()
        } else {
            txts.join("\n")
        },
    ))
}

async fn prove_tls_health(candidate: &Candidate, token: &ScopeToken) -> Result<RawExchangeProof> {
    let host = candidate.finding_draft.target.as_str();
    let reason = candidate
        .finding_draft
        .evidence
        .extra
        .get("reason")
        .and_then(|v| v.as_str())
        .context("TLS health candidate missing evidence.extra.reason")?;

    // Live re-confirm: scoped handshake + evaluate — never trust the
    // validator's stored extra alone. The proof response carries the raw
    // leaf material (issuer/subject/notAfter/protocol + PEM) so a client
    // can re-check with openssl without trusting Colonia's `reason`.
    let observation = observe_tls_handshake(host, token).await?;
    let live = evaluate_tls_health(host, &observation, Timestamp::now());
    let still = live.iter().any(|c| {
        c.finding_draft
            .evidence
            .extra
            .get("reason")
            .and_then(|v| v.as_str())
            == Some(reason)
    });
    if !still {
        bail!(
            "live TLS health re-check of {host} no longer confirms reason={reason}; refusing to sign"
        );
    }

    let response = serde_json::json!({
        "reason": reason,
        "check": live.iter()
            .find(|c| {
                c.finding_draft.evidence.extra.get("reason").and_then(|v| v.as_str())
                    == Some(reason)
            })
            .and_then(|c| c.finding_draft.evidence.extra.get("check").cloned())
            .unwrap_or(serde_json::Value::Null),
        "issuer": observation.issuer,
        "subject": observation.subject,
        "not_after": observation.not_after.to_rfc3339(),
        "negotiated_version": observation.negotiated_version.as_str(),
        "chain_validated": observation.chain_validated,
        "self_signed": observation.self_signed,
        "leaf_pem": observation.leaf_pem(),
    });

    Ok(RawExchangeProof::from_utf8_exchange(
        format!("TLS handshake inspection https://{host}/ (reason={reason})"),
        response.to_string(),
    ))
}

async fn prove_unauth_service(
    candidate: &Candidate,
    token: &ScopeToken,
) -> Result<RawExchangeProof> {
    let target = candidate.finding_draft.target.as_str();
    let (host, port) = split_host_port(target)?;
    let service = candidate
        .finding_draft
        .evidence
        .extra
        .get("service")
        .and_then(|v| v.as_str())
        .context("unauth candidate missing evidence.extra.service")?;
    let kind = match service {
        "redis" => ServiceKind::Redis,
        "mongodb" => ServiceKind::MongoDb,
        "elasticsearch" => ServiceKind::Elasticsearch,
        other => bail!("unknown unauth service kind {other:?}"),
    };
    let probe = candidate
        .finding_draft
        .evidence
        .extra
        .get("probe")
        .and_then(|v| v.as_str())
        .unwrap_or(service);

    let live = check_unauthenticated_service(host, port, kind, token)
        .await?
        .context("live unauth re-check no longer confirms an unauthenticated service")?;

    if live
        .finding_draft
        .evidence
        .extra
        .get("unauthenticated_confirmed")
        .and_then(|v| v.as_bool())
        != Some(true)
    {
        bail!("live unauth re-check missing unauthenticated_confirmed signal");
    }

    // Safety: never embed Redis/Mongo/ES response bodies in the proof —
    // only the same success signal the validator records.
    Ok(RawExchangeProof::from_utf8_exchange(
        format!("read-only {service} probe to {host}:{port} ({probe})"),
        format!(
            "unauthenticated_confirmed=true\nprobe={probe}\nread_only=true\n\
             (response body deliberately omitted from proof evidence)"
        ),
    ))
}

fn bare_host(target: &str) -> &str {
    match target.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => target,
    }
}

fn split_host_port(target: &str) -> Result<(&str, u16)> {
    let (host, port_str) = target
        .rsplit_once(':')
        .context("unauth target must be host:port")?;
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid port in unauth target {target:?}"))?;
    Ok((host, port))
}

fn format_http_exchange(status: StatusCode, headers: &HeaderMap, body: &str) -> String {
    let mut out = format!("HTTP/1.1 {status}\n");
    for (name, value) in headers.iter() {
        if let Ok(v) = value.to_str() {
            out.push_str(name.as_str());
            out.push_str(": ");
            out.push_str(v);
            out.push('\n');
        }
    }
    out.push('\n');
    out.push_str(body);
    out
}

fn truncate_body(body: &str, max: usize) -> String {
    if body.len() <= max {
        body.to_string()
    } else {
        format!("{}…", &body[..max])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::finding::{Evidence, Finding, Severity};
    use colonia_common::proof::{HttpReplayProof, Proof, RawExchangeProof};
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::{Duration, Timestamp};
    use colonia_common::validator_contract::Confidence;
    use colonia_validator::{
        CORS_PROBE_ORIGIN, DEFAULT_PATH_FINGERPRINTS, OPEN_REDIRECT_PROBE_URL,
        REASON_CERT_SELF_SIGNED, REASON_MISSING_SPF, SOURCE_HARDCODED_KNOWN_CVES, ServiceKind,
        VersionLookupCache, check_dns_hygiene, check_known_paths, check_reflected_xss,
        check_response_hygiene, check_ssti, check_tls_health, check_unauthenticated_service,
        check_version_fingerprint, cors_reflected_origin_with_credentials,
        evaluated_at_injection_point, open_redirect_probe_url, unescaped_marker_reflected,
    };
    use std::path::PathBuf;
    use uuid::Uuid;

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

    fn unique_temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("colonia-prover-m2-{label}-{}", Uuid::new_v4()))
    }

    /// Write artifact + detached sig + pubkey, then require
    /// `colonia_verify::verify_artifact` PASS — not a hand-rolled check.
    fn assert_verifies_via_colonia_verify(artifact: &SignedArtifact, signing_key: &SigningKey) {
        let dir = unique_temp_dir("verify");
        std::fs::create_dir_all(&dir).unwrap();
        let (json_path, sig_path) =
            crate::write_artifact_files(artifact, &dir, signing_key).expect("write artifacts");
        let pubkey_path = dir.join("issuer.pub");
        std::fs::write(
            &pubkey_path,
            hex::encode(signing_key.verifying_key().to_bytes()),
        )
        .unwrap();

        let verified = colonia_verify::verify_artifact(&json_path, &sig_path, &pubkey_path)
            .expect("colonia-verify must PASS on a freshly proven M2 artifact");
        assert_eq!(verified.finding.id, artifact.finding.id);
        assert_eq!(verified.proof_kind, artifact.proof_kind);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_response_hygiene_proves_and_verifies() {
        let host = "localhost:8084";
        let token = token_for(vec![host]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();

        let candidates = check_response_hygiene(host, &http, &token)
            .await
            .expect("hygiene fixture must respond");
        let candidate = candidates
            .into_iter()
            .find(|c| c.finding_draft.vuln_class == VulnClass::MissingSecurityHeaders)
            .expect("bad hygiene fixture must yield MissingSecurityHeaders");

        let artifact = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect("prove_single_exchange must succeed against hygiene fixture");
        assert_eq!(artifact.proof_kind, "http-replay");
        assert_verifies_via_colonia_verify(&artifact, &signing_key);
    }

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_known_paths_proves_and_verifies() {
        let host = "localhost:8085";
        let token = token_for(vec![host]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();

        let candidates = check_known_paths(host, &http, &token, DEFAULT_PATH_FINGERPRINTS)
            .await
            .expect("known-paths fixture must respond");
        let candidate = candidates
            .into_iter()
            .find(|c| c.finding_draft.vuln_class == VulnClass::ExposedSecretFile)
            .expect("known-paths fixture must expose /.env");

        let artifact = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect("prove_single_exchange must succeed against known-paths fixture");
        assert_eq!(artifact.proof_kind, "http-replay");
        assert_verifies_via_colonia_verify(&artifact, &signing_key);
    }

    #[tokio::test]
    async fn fake_dns_hygiene_proves_and_verifies() {
        // No Docker DNS fixture — FakeDnsResolve is the intentional seam.
        let domain = "dns-hygiene.colonia.test";
        let token = token_for(vec![domain]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let dns = colonia_common::recon_contract::FakeDnsResolve::new()
            .with_txt(domain, vec![]) // missing SPF
            .with_txt(format!("_dmarc.{domain}"), vec![]);

        let candidates = check_dns_hygiene(domain, &dns, &token)
            .await
            .expect("fake DNS check must succeed");
        let candidate = candidates
            .into_iter()
            .find(|c| {
                c.finding_draft
                    .evidence
                    .extra
                    .get("reason")
                    .and_then(|v| v.as_str())
                    == Some(REASON_MISSING_SPF)
            })
            .expect("missing SPF candidate");

        let artifact =
            prove_single_exchange_with_dns(&candidate, &http, &token, &signing_key, &dns)
                .await
                .expect("DNS prove must succeed against FakeDnsResolve");
        assert_eq!(artifact.proof_kind, "raw-exchange");
        assert_verifies_via_colonia_verify(&artifact, &signing_key);
    }

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_tls_health_proves_and_verifies() {
        let host = "localhost:8543";
        let token = token_for(vec![host]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();

        let candidates = check_tls_health(host, &token)
            .await
            .expect("tls fixture handshake must run");
        let candidate = candidates
            .into_iter()
            .find(|c| {
                c.finding_draft
                    .evidence
                    .extra
                    .get("reason")
                    .and_then(|v| v.as_str())
                    == Some(REASON_CERT_SELF_SIGNED)
            })
            .expect("self-signed TLS fixture must flag cert_self_signed");

        // Finding extra must already carry independently-verifiable raw facts
        // (not only a derived reason) — the shape before proving.
        let finding_extra = &candidate.finding_draft.evidence.extra;
        assert!(
            finding_extra
                .get("leaf_pem")
                .and_then(|v| v.as_str())
                .is_some_and(|p| p.contains("-----BEGIN CERTIFICATE-----")),
            "validator TLS finding extra must include leaf PEM, got {finding_extra}"
        );

        let artifact = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect("prove_single_exchange must succeed against TLS fixture");
        assert_eq!(artifact.proof_kind, "raw-exchange");

        // PEM (and raw fields) must round-trip through the signed evidence blob.
        use colonia_common::proof::{Proof, RawExchangeProof};
        let decoded = RawExchangeProof::from_evidence_bytes(&artifact.proof_evidence)
            .expect("raw-exchange evidence must decode");
        let response_json: serde_json::Value =
            serde_json::from_slice(&decoded.response).expect("TLS proof response must be JSON");
        let pem = response_json
            .get("leaf_pem")
            .and_then(|v| v.as_str())
            .expect("TLS proof response must include leaf_pem");
        assert!(
            pem.contains("-----BEGIN CERTIFICATE-----")
                && pem.contains("-----END CERTIFICATE-----"),
            "leaf_pem must be a full PEM block"
        );
        assert!(
            response_json
                .get("issuer")
                .and_then(|v| v.as_str())
                .is_some()
        );
        assert!(
            response_json
                .get("subject")
                .and_then(|v| v.as_str())
                .is_some()
        );
        assert!(
            response_json
                .get("not_after")
                .and_then(|v| v.as_str())
                .is_some()
        );
        assert!(
            response_json
                .get("negotiated_version")
                .and_then(|v| v.as_str())
                .is_some()
        );
        // Round-trip: re-encoding the decoded proof must match the artifact bytes.
        assert_eq!(
            RawExchangeProof {
                request: decoded.request.clone(),
                response: decoded.response.clone(),
            }
            .evidence_bytes(),
            artifact.proof_evidence
        );

        assert_verifies_via_colonia_verify(&artifact, &signing_key);
    }

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_unauth_redis_proves_and_verifies() {
        let host = "localhost";
        let port = 6380;
        let token = token_for(vec![host]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();

        let candidate = check_unauthenticated_service(host, port, ServiceKind::Redis, &token)
            .await
            .expect("redis probe must not error")
            .expect("unauth redis fixture must produce a candidate");

        let artifact = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect("prove_single_exchange must succeed against redis fixture");
        assert_eq!(artifact.proof_kind, "raw-exchange");
        // Safety: proof must not embed a Redis INFO-style dump.
        let evidence = String::from_utf8_lossy(&artifact.proof_evidence);
        assert!(evidence.contains("unauthenticated_confirmed=true"));
        assert!(!evidence.contains("redis_version"));
        assert_verifies_via_colonia_verify(&artifact, &signing_key);
    }

    /// A proof re-fetches the target and signs what it saw. A target that
    /// answers with a body larger than the cap must make the prover refuse to
    /// sign: signing a body it declined to read in full would put evidence in
    /// an artifact that does not match what the target sent.
    #[tokio::test]
    async fn a_target_body_over_the_cap_means_no_artifact_is_signed() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![
                b'a';
                colonia_common::http_body::MAX_TARGET_BODY_BYTES
                    + 1
            ]))
            .mount(&server)
            .await;
        let host = server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let candidate = Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: host.clone(),
                vuln_class: VulnClass::MissingSecurityHeaders,
                severity: Severity::Medium,
                discovered_at: Timestamp::now(),
                evidence: Evidence::default(),
            },
            confidence: Confidence::Confirmed,
        };

        let err =
            prove_single_exchange(&candidate, &Client::new(), &token, &generate_dev_keypair())
                .await
                .expect_err("an oversized body must not be signed");
        assert!(
            format!("{err:#}").contains("-byte cap"),
            "refused for the wrong reason: {err:#}"
        );
    }

    /// The open-redirect proof builds its own no-follow client, so it is not
    /// covered by the caller's client. It must obey the address policy anyway:
    /// a name in scope that resolves to loopback is not a target under the
    /// default policy, and nothing may connect to it.
    #[tokio::test]
    async fn the_open_redirect_proof_obeys_the_address_policy() {
        use colonia_common::net_policy::AddressPolicy;
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(302).insert_header("location", OPEN_REDIRECT_PROBE_URL),
            )
            .mount(&server)
            .await;
        let host = format!("localhost:{}", server.address().port());
        let candidate = Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: host.clone(),
                vuln_class: VulnClass::OpenRedirect,
                severity: Severity::Medium,
                discovered_at: Timestamp::now(),
                evidence: Evidence::default(),
            },
            confidence: Confidence::Confirmed,
        };
        let signing_key = generate_dev_keypair();

        let strict = token_for(vec![host.as_str()]).with_address_policy(AddressPolicy::PublicOnly);
        let err = prove_single_exchange(&candidate, &Client::new(), &strict, &signing_key)
            .await
            .expect_err("a loopback target must not be proven under the default policy");
        assert!(
            format!("{err:#}").contains("address policy"),
            "refused for the wrong reason: {err:#}"
        );
        assert!(
            server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty(),
            "a refused address must not be connected to"
        );

        // With the opt-in the very same candidate is proven, so the refusal
        // above came from the policy and from nothing else.
        let relaxed = strict.with_address_policy(AddressPolicy::AllowPrivate);
        prove_single_exchange(&candidate, &Client::new(), &relaxed, &signing_key)
            .await
            .expect("with the opt-in the redirect is proven");
    }

    #[tokio::test]
    async fn out_of_scope_is_rejected_before_http() {
        let token = token_for(vec!["in-scope.example.com"]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let candidate = Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: "out-of-scope.example.com".to_string(),
                vuln_class: VulnClass::MissingSecurityHeaders,
                severity: Severity::Medium,
                discovered_at: Timestamp::now(),
                evidence: Evidence::default(),
            },
            confidence: Confidence::Confirmed,
        };
        let err = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect_err("out-of-scope must fail assert_in_scope");
        let _ = err;
    }

    #[tokio::test]
    async fn dns_entry_point_without_resolver_refuses_weak_dns() {
        let token = token_for(vec!["example.com"]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let candidate = Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: "example.com".to_string(),
                vuln_class: VulnClass::WeakDnsHygiene,
                severity: Severity::Medium,
                discovered_at: Timestamp::now(),
                evidence: Evidence {
                    raw_request: None,
                    raw_response: None,
                    extra: serde_json::json!({"reason": REASON_MISSING_SPF}),
                },
            },
            confidence: Confidence::Confirmed,
        };
        let err = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect_err("prove_single_exchange must refuse DNS without a resolver");
        assert!(
            err.to_string().contains("DnsResolve"),
            "error should mention DnsResolve, got: {err}"
        );
    }

    fn http_replay_response_half(evidence: &[u8]) -> String {
        let nul = evidence
            .iter()
            .position(|&b| b == 0)
            .expect("http-replay evidence must contain NUL separator");
        String::from_utf8(evidence[nul + 1..].to_vec()).expect("response half UTF-8")
    }

    fn header_line_value(http_text: &str, name: &str) -> Option<String> {
        for line in http_text.lines() {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
        None
    }

    /// Signed CORS evidence alone must still satisfy
    /// [`cors_reflected_origin_with_credentials`] — the same predicate
    /// [`colonia_validator::check_cors`] uses — with no pipeline context.
    #[test]
    fn signed_cors_evidence_bytes_alone_satisfy_cors_detection() {
        let proof = HttpReplayProof {
            request: format!("GET http://host/cors HTTP/1.1\nOrigin: {CORS_PROBE_ORIGIN}"),
            response: format!(
                "HTTP/1.1 200\naccess-control-allow-origin: {CORS_PROBE_ORIGIN}\n\
                 access-control-allow-credentials: true\n"
            ),
        };
        let finding = Finding {
            id: Uuid::new_v4(),
            target: "host".into(),
            vuln_class: VulnClass::CorsMisconfiguration,
            severity: Severity::High,
            discovered_at: Timestamp::now(),
            evidence: Evidence {
                raw_request: None,
                raw_response: None,
                extra: serde_json::json!({}),
            },
        };
        let signing_key = generate_dev_keypair();
        let artifact = SignedArtifact::sign(finding, &proof, &signing_key);
        let response = http_replay_response_half(&artifact.proof_evidence);
        let acao = header_line_value(&response, "access-control-allow-origin");
        let acac = header_line_value(&response, "access-control-allow-credentials");
        assert!(
            cors_reflected_origin_with_credentials(acao.as_deref(), acac.as_deref()),
            "signed response bytes alone must still match check_cors's detector; \
             got acao={acao:?} acac={acac:?}"
        );
    }

    /// Signed XSS evidence alone must still satisfy
    /// [`unescaped_marker_reflected`] — the same predicate
    /// [`colonia_validator::check_reflected_xss`] uses — with no pipeline context.
    #[test]
    fn signed_xss_evidence_bytes_alone_satisfy_xss_detection() {
        let marker = "<colonia-xss-probe-deadbeefcafebabe>";
        let body = format!("<html><body>echo: {marker}</body></html>");
        assert!(
            unescaped_marker_reflected(&body, marker),
            "fixture body must already satisfy the XSS detector"
        );
        let proof = HttpReplayProof {
            request: format!(
                "GET http://host/search?q={} HTTP/1.1",
                percent_encode_query_component(marker)
            ),
            response: format!("HTTP/1.1 200\n\n{body}"),
        };
        let finding = Finding {
            id: Uuid::new_v4(),
            target: "host".into(),
            vuln_class: VulnClass::ReflectedXss,
            severity: Severity::High,
            discovered_at: Timestamp::now(),
            evidence: Evidence {
                raw_request: None,
                raw_response: None,
                extra: serde_json::json!({
                    "marker": marker,
                    "path": "/search",
                    "parameter": "q",
                }),
            },
        };
        let signing_key = generate_dev_keypair();
        let artifact = SignedArtifact::sign(finding, &proof, &signing_key);
        let response = http_replay_response_half(&artifact.proof_evidence);
        let body_only = response
            .split_once("\n\n")
            .map(|(_, b)| b)
            .unwrap_or(&response);
        assert!(
            unescaped_marker_reflected(body_only, marker),
            "signed XSS response bytes alone must still match check_reflected_xss's detector"
        );
    }

    /// Signed SSTI evidence alone must still satisfy
    /// [`evaluated_at_injection_point`] — the same predicate
    /// [`colonia_validator::check_ssti`] uses — with no pipeline context.
    #[test]
    fn signed_ssti_evidence_bytes_alone_satisfy_ssti_detection() {
        let left = "cLdeadbeefcafebabe0011223344556677";
        let right = "cR0011223344556677deadbeefcafebabe";
        let body = format!("result={left}49{right}");
        assert!(
            evaluated_at_injection_point(&body, left, right),
            "fixture body must already satisfy the SSTI detector"
        );
        let proof = HttpReplayProof {
            request: "GET http://host/greet?name=… HTTP/1.1".into(),
            response: format!("HTTP/1.1 200\n\n{body}"),
        };
        let finding = Finding {
            id: Uuid::new_v4(),
            target: "host".into(),
            vuln_class: VulnClass::ServerSideTemplateInjection,
            severity: Severity::High,
            discovered_at: Timestamp::now(),
            evidence: Evidence {
                raw_request: None,
                raw_response: None,
                extra: serde_json::json!({
                    "canary_left": left,
                    "canary_right": right,
                }),
            },
        };
        let signing_key = generate_dev_keypair();
        let artifact = SignedArtifact::sign(finding, &proof, &signing_key);
        let response = http_replay_response_half(&artifact.proof_evidence);
        let body_only = response
            .split_once("\n\n")
            .map(|(_, b)| b)
            .unwrap_or(&response);
        assert!(
            evaluated_at_injection_point(body_only, left, right),
            "signed SSTI response bytes alone must still match check_ssti's detector"
        );
    }

    /// Version-banner artifact must record the live `Server:` banner in
    /// raw-exchange proof bytes and the CVE ID / source distinctly in
    /// finding.extra, labeled as matched at detection time.
    #[test]
    fn signed_version_banner_artifact_records_live_banner_and_cve_distinctly() {
        let banner = "Apache/2.4.49 (Unix)";
        let proof = RawExchangeProof::from_utf8_exchange(
            "GET http://host/ HTTP/1.1",
            format!("HTTP/1.1 200\nServer: {banner}\n"),
        );
        assert_eq!(proof.kind(), "raw-exchange");
        let finding = Finding {
            id: Uuid::new_v4(),
            target: "host".into(),
            vuln_class: VulnClass::VulnerableSoftwareVersion,
            severity: Severity::Critical,
            discovered_at: Timestamp::now(),
            evidence: Evidence {
                raw_request: Some("GET http://host/".into()),
                raw_response: Some(format!("HTTP 200\nServer: {banner}")),
                extra: serde_json::json!({
                    "banner": banner,
                    "product": "Apache",
                    "version": "2.4.49",
                    "cve_ids": ["CVE-2021-41773"],
                    "source": SOURCE_HARDCODED_KNOWN_CVES,
                    "cve_match_timing": "matched_at_detection",
                    "proof_live_banner": banner,
                }),
            },
        };
        let signing_key = generate_dev_keypair();
        let artifact = SignedArtifact::sign(finding, &proof, &signing_key);
        assert_eq!(artifact.proof_kind, "raw-exchange");
        // Default (non-replay) hash/signature verification does not depend on
        // proof kind — still must PASS.
        assert_verifies_via_colonia_verify(&artifact, &signing_key);

        let decoded = RawExchangeProof::from_evidence_bytes(&artifact.proof_evidence)
            .expect("raw-exchange framing");
        let response = String::from_utf8(decoded.response).expect("response UTF-8");
        assert!(
            response.contains(&format!("Server: {banner}")),
            "proof bytes must carry the live Server: banner, got {response:?}"
        );
        let cves = artifact
            .finding
            .evidence
            .extra
            .get("cve_ids")
            .and_then(|v| v.as_array())
            .expect("cve_ids in finding.extra");
        assert!(
            cves.iter().any(|v| v.as_str() == Some("CVE-2021-41773")),
            "finding.extra must carry the CVE distinctly from the banner"
        );
        assert_eq!(
            artifact
                .finding
                .evidence
                .extra
                .get("source")
                .and_then(|v| v.as_str()),
            Some(SOURCE_HARDCODED_KNOWN_CVES)
        );
        assert_eq!(
            artifact
                .finding
                .evidence
                .extra
                .get("cve_match_timing")
                .and_then(|v| v.as_str()),
            Some("matched_at_detection"),
            "CVE attribution must be labeled as scan-time, not live re-verification"
        );
    }

    #[test]
    fn signed_open_redirect_evidence_bytes_alone_satisfy_redirect_detection() {
        let proof = HttpReplayProof {
            request: format!("GET {} HTTP/1.1", open_redirect_probe_url("host", "url")),
            response: format!("HTTP/1.1 302\nlocation: {OPEN_REDIRECT_PROBE_URL}\n"),
        };
        let response = http_replay_response_half(&proof.evidence_bytes());
        let location = header_line_value(&response, "location");
        assert_eq!(
            location.as_deref(),
            Some(OPEN_REDIRECT_PROBE_URL),
            "signed redirect response must contain the exact probe Location"
        );
    }

    #[test]
    fn signed_known_path_evidence_bytes_alone_satisfy_dotenv_fingerprint() {
        let fp = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .find(|fp| fp.path == "/.env")
            .expect("/.env fingerprint");
        let body = "API_KEY=secret\nAPP_ENV=prod\nDATABASE_URL=postgres://x\n";
        assert!(fp.matches_body(body), "fixture body must match fingerprint");
        let proof = HttpReplayProof {
            request: "GET http://host/.env HTTP/1.1".into(),
            response: format!("HTTP/1.1 200\n\n{body}"),
        };
        let response = http_replay_response_half(&proof.evidence_bytes());
        let body_only = response
            .split_once("\n\n")
            .map(|(_, b)| b)
            .unwrap_or(&response);
        assert!(
            fp.matches_body(body_only),
            "signed known-path body alone must satisfy PathFingerprint::matches_body"
        );
    }

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_cors_signed_bytes_satisfy_detection_without_pipeline() {
        let host = "localhost:8084";
        let token = token_for(vec![host]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let candidates = colonia_validator::check_cors(host, &http, &token)
            .await
            .expect("cors check");
        let candidate = candidates
            .into_iter()
            .next()
            .expect("bad hygiene fixture must flag CORS");
        let artifact = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect("prove CORS");
        assert_eq!(artifact.proof_kind, "http-replay");
        let response = http_replay_response_half(&artifact.proof_evidence);
        let acao = header_line_value(&response, "access-control-allow-origin");
        let acac = header_line_value(&response, "access-control-allow-credentials");
        assert!(
            cors_reflected_origin_with_credentials(acao.as_deref(), acac.as_deref()),
            "fixture-signed CORS bytes alone must still match check_cors's detector"
        );
        assert_verifies_via_colonia_verify(&artifact, &signing_key);
    }

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_open_redirect_signed_bytes_satisfy_detection_without_pipeline() {
        let host = "localhost:8084";
        let token = token_for(vec![host]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let candidates = colonia_validator::check_open_redirect(host, &http, &token)
            .await
            .expect("redirect check");
        let candidate = candidates
            .into_iter()
            .next()
            .expect("bad hygiene fixture must flag open redirect");
        let param = candidate
            .finding_draft
            .evidence
            .extra
            .get("parameter")
            .and_then(|v| v.as_str())
            .expect("open-redirect candidate stores parameter");
        let expected_url = open_redirect_probe_url(host, param);
        let expected_raw = format!("GET {expected_url}");
        assert_eq!(
            candidate.finding_draft.evidence.raw_request.as_deref(),
            Some(expected_raw.as_str()),
            "validator raw_request must be byte-identical to open_redirect_probe_url"
        );
        let artifact = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect("prove open redirect");
        let request_half = {
            let evidence = &artifact.proof_evidence;
            let nul = evidence
                .iter()
                .position(|&b| b == 0)
                .expect("NUL separator");
            String::from_utf8(evidence[..nul].to_vec()).expect("request UTF-8")
        };
        assert!(
            request_half.contains(&expected_url),
            "signed request must embed the same URL bytes the validator classified; \
             request={request_half:?} expected_url={expected_url}"
        );
        let response = http_replay_response_half(&artifact.proof_evidence);
        assert_eq!(
            header_line_value(&response, "location").as_deref(),
            Some(OPEN_REDIRECT_PROBE_URL)
        );
        assert_verifies_via_colonia_verify(&artifact, &signing_key);
    }

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_known_path_signed_bytes_satisfy_fingerprint_without_pipeline() {
        let host = "localhost:8085";
        let token = token_for(vec![host]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let candidates = check_known_paths(host, &http, &token, DEFAULT_PATH_FINGERPRINTS)
            .await
            .expect("known-paths");
        let candidate = candidates
            .into_iter()
            .find(|c| c.finding_draft.vuln_class == VulnClass::ExposedSecretFile)
            .expect("/.env");
        let path = candidate
            .finding_draft
            .evidence
            .extra
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap();
        let fp = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .find(|fp| fp.path == path)
            .unwrap();
        let artifact = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect("prove known path");
        let response = http_replay_response_half(&artifact.proof_evidence);
        let body_only = response
            .split_once("\n\n")
            .map(|(_, b)| b)
            .unwrap_or(&response);
        assert!(
            fp.matches_body(body_only),
            "signed evidence body alone must match the fingerprint"
        );
        assert_verifies_via_colonia_verify(&artifact, &signing_key);
    }

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_xss_signed_bytes_satisfy_detection_without_pipeline() {
        let host = "localhost:8087";
        let token = token_for(vec![host]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let candidates = check_reflected_xss(host, &http, &token)
            .await
            .expect("xss check");
        let candidate = candidates
            .into_iter()
            .next()
            .expect("xss-bad fixture must flag ReflectedXss");
        let marker = candidate
            .finding_draft
            .evidence
            .extra
            .get("marker")
            .and_then(|v| v.as_str())
            .expect("marker")
            .to_string();
        let artifact = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect("prove XSS");
        assert_eq!(artifact.proof_kind, "http-replay");
        let response = http_replay_response_half(&artifact.proof_evidence);
        let body_only = response
            .split_once("\n\n")
            .map(|(_, b)| b)
            .unwrap_or(&response);
        assert!(
            unescaped_marker_reflected(body_only, &marker),
            "fixture-signed XSS bytes alone must still match check_reflected_xss's detector"
        );
        assert_verifies_via_colonia_verify(&artifact, &signing_key);
    }

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_ssti_signed_bytes_satisfy_detection_without_pipeline() {
        let host = "localhost:8088";
        let token = token_for(vec![host]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let candidates = check_ssti(host, &http, &token).await.expect("ssti check");
        let candidate = candidates
            .into_iter()
            .next()
            .expect("ssti-vulnerable fixture must flag SSTI");
        let left = candidate
            .finding_draft
            .evidence
            .extra
            .get("canary_left")
            .and_then(|v| v.as_str())
            .expect("canary_left")
            .to_string();
        let right = candidate
            .finding_draft
            .evidence
            .extra
            .get("canary_right")
            .and_then(|v| v.as_str())
            .expect("canary_right")
            .to_string();
        let artifact = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect("prove SSTI");
        assert_eq!(artifact.proof_kind, "http-replay");
        let response = http_replay_response_half(&artifact.proof_evidence);
        let body_only = response
            .split_once("\n\n")
            .map(|(_, b)| b)
            .unwrap_or(&response);
        assert!(
            evaluated_at_injection_point(body_only, &left, &right),
            "fixture-signed SSTI bytes alone must still match check_ssti's detector"
        );
        assert_verifies_via_colonia_verify(&artifact, &signing_key);
    }

    #[ignore = "requires fixture stack; set COLONIA_PROVER_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_version_banner_artifact_records_live_banner_and_cve() {
        let host = "localhost:8090";
        let token = token_for(vec![host]);
        let http = Client::new();
        let signing_key = generate_dev_keypair();
        let cache = VersionLookupCache::new();
        let candidates = check_version_fingerprint(host, &http, &token, &cache)
            .await
            .expect("version-banner check");
        let candidate = candidates
            .into_iter()
            .next()
            .expect("version-banner-old must flag VulnerableSoftwareVersion");
        let artifact = prove_single_exchange(&candidate, &http, &token, &signing_key)
            .await
            .expect("prove version banner");
        assert_eq!(
            artifact.proof_kind, "raw-exchange",
            "version-banner proofs must be raw-exchange so --replay refuses cleanly"
        );
        // Default verify (hash + signatures) must still PASS for raw-exchange.
        assert_verifies_via_colonia_verify(&artifact, &signing_key);

        let decoded = RawExchangeProof::from_evidence_bytes(&artifact.proof_evidence)
            .expect("raw-exchange framing");
        let response = String::from_utf8(decoded.response).expect("response UTF-8");
        assert!(
            response.contains("Server: Apache/2.4.49 (Unix)"),
            "proof must carry the live re-confirmed Server: banner, got {response:?}"
        );
        let cves = artifact
            .finding
            .evidence
            .extra
            .get("cve_ids")
            .and_then(|v| v.as_array())
            .expect("cve_ids");
        assert!(
            cves.iter().any(|v| v.as_str() == Some("CVE-2021-41773")),
            "finding must still carry the detection-time CVE distinctly"
        );
        assert_eq!(
            artifact
                .finding
                .evidence
                .extra
                .get("cve_match_timing")
                .and_then(|v| v.as_str()),
            Some("matched_at_detection")
        );
        assert_eq!(
            artifact
                .finding
                .evidence
                .extra
                .get("source")
                .and_then(|v| v.as_str()),
            Some(SOURCE_HARDCODED_KNOWN_CVES)
        );
    }
}
