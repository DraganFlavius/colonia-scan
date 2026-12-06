//! Known-path exposure checks (Milestone 2 Mechanism 2).
//!
//! A data-driven complement to [`crate::check_exposed_git`]: that Milestone 1
//! check stays specialized (`.git/HEAD` + optional `.git/config`) and is
//! **not** rewritten here. This module walks a [`PathFingerprint`] table,
//! GETs each path once the host is in scope, and flags only when **status
//! (if specified) and body signature both agree** — the same discipline as
//! [`crate::check_takeover`]. A generic 200/404 alone never produces a
//! candidate.

use colonia_common::finding::{Evidence, Finding, VulnClass};
use colonia_common::http_body::{self, MAX_TARGET_BODY_BYTES};
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::timestamp::Timestamp;
use colonia_common::validator_contract::{Candidate, Confidence, PathFingerprint};
use reqwest::Client;
use uuid::Uuid;

use crate::dotenv_secret::{
    classify_dotenv_secret_exposure, dotenv_triage_context, merge_needs_proof_extra,
};

/// `assert_in_scope` once, then GET each fingerprint's path. Flags a
/// [`Candidate`] only when the optional expected status matches **and**
/// [`PathFingerprint::matches_bytes`] succeeds. Network errors on an
/// individual path are logged and skipped so one dead path cannot abort
/// the rest of the table. Bodies are read as raw bytes so binary magics
/// (e.g. ZIP local-file headers) are not corrupted by UTF-8 decoding.
pub async fn check_known_paths(
    host: &str,
    http: &Client,
    token: &ScopeToken,
    fingerprints: &[PathFingerprint],
) -> anyhow::Result<Vec<Candidate>> {
    assert_in_scope(token, host)?;

    let mut out = Vec::new();
    for fp in fingerprints {
        let url = format!("http://{host}{}", fp.path);
        let response = match http.get(&url).send().await {
            Ok(response) => response,
            Err(err) => {
                tracing::warn!(
                    host,
                    path = fp.path,
                    error = %err,
                    "known-path GET failed; skipping this fingerprint"
                );
                continue;
            }
        };

        let status = response.status().as_u16();
        let status_matches = fp.http_status.is_none_or(|expected| status == expected);

        let body = match http_body::read_bytes(response, MAX_TARGET_BODY_BYTES).await {
            Ok(body) => body,
            Err(err) => {
                tracing::warn!(
                    host,
                    path = fp.path,
                    error = %err,
                    "known-path body read failed; skipping this fingerprint"
                );
                continue;
            }
        };

        // Both signals must agree. Status alone (e.g. a generic 200) is never
        // enough — mirrors check_takeover's CNAME+body discipline.
        if !status_matches || !fp.matches_bytes(&body) {
            continue;
        }

        let body_for_evidence = String::from_utf8_lossy(&body);
        let base_extra = serde_json::json!({
            "path": fp.path,
            "service_name": fp.service_name,
            "http_status": status,
            "matched_body_signature": fp.body_signature,
            "matched_extra_body_signatures": fp.extra_body_signatures,
            "matched_body_magic": fp.body_magic.map(|m| {
                m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
            }),
        });

        // ExposedSecretFile only: fingerprint confirms exposure exists.
        // Placeholders and test-mode prefixes → NeedsProof + TriageContext.
        // Live-shaped (no placeholder) and Val A dummy → Confirmed.
        // Other known-path classes never enter value classification.
        let (confidence, extra) = if fp.vuln_class == VulnClass::ExposedSecretFile {
            let (confidence, reason, captured) =
                classify_dotenv_secret_exposure(&body_for_evidence);
            match reason {
                Some(reason) => {
                    let triage = dotenv_triage_context(
                        fp.path,
                        &body_for_evidence,
                        &captured,
                        reason,
                        None,
                        status,
                    );
                    (confidence, merge_needs_proof_extra(base_extra, &triage))
                }
                None => (Confidence::Confirmed, base_extra),
            }
        } else {
            (Confidence::Confirmed, base_extra)
        };

        out.push(Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: host.to_string(),
                vuln_class: fp.vuln_class,
                severity: fp.severity,
                discovered_at: Timestamp::now(),
                evidence: Evidence {
                    raw_request: Some(format!("GET {url}")),
                    raw_response: Some(truncate_for_evidence(&body_for_evidence)),
                    extra,
                },
            },
            confidence,
        });
    }

    Ok(out)
}

fn truncate_for_evidence(body: &str) -> String {
    const MAX: usize = 4096;
    if body.len() <= MAX {
        body.to_string()
    } else {
        format!("{}…", &body[..MAX])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path_fingerprints::DEFAULT_PATH_FINGERPRINTS;
    use colonia_common::finding::VulnClass;
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::Duration;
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

    fn classes_of(candidates: &[Candidate]) -> Vec<VulnClass> {
        let mut v: Vec<_> = candidates
            .iter()
            .map(|c| c.finding_draft.vuln_class)
            .collect();
        v.sort_by_key(|c| format!("{c:?}"));
        v
    }

    fn paths_of(candidates: &[Candidate]) -> Vec<String> {
        candidates
            .iter()
            .filter_map(|c| {
                c.finding_draft
                    .evidence
                    .extra
                    .get("path")?
                    .as_str()
                    .map(str::to_string)
            })
            .collect()
    }

    // ---- real fixture stack (localhost:8085) ----------------------------

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_known_paths_host_flags_each_simulated_fingerprint() {
        let host = "localhost:8085";
        let token = token_for(vec![host]);
        let http = Client::new();

        let candidates = check_known_paths(host, &http, &token, DEFAULT_PATH_FINGERPRINTS)
            .await
            .expect("known-paths fixture sweep must succeed");

        let paths = paths_of(&candidates);
        for required in [
            "/.env",
            "/backup.sql.bak",
            "/actuator/health",
            "/phpmyadmin/",
            "/swagger-ui.html",
            "/api-docs",
            "/listing/",
        ] {
            assert!(
                paths.iter().any(|p| p == required),
                "expected fixture path {required} to be flagged, got {paths:?}"
            );
        }

        let classes = classes_of(&candidates);
        assert!(classes.contains(&VulnClass::ExposedSecretFile));
        assert!(classes.contains(&VulnClass::ExposedBackupFile));
        assert!(classes.contains(&VulnClass::ExposedAdminPanel));
        assert!(classes.contains(&VulnClass::ExposedApiDocumentation));
        assert!(classes.contains(&VulnClass::DirectoryListingEnabled));

        // Paths the fixture does not serve must not be forced into findings.
        assert!(!paths.iter().any(|p| p == "/.env.local"));
        assert!(!paths.iter().any(|p| p == "/backup.zip"));
    }

    #[tokio::test]
    async fn page_that_merely_contains_printable_pk_is_not_flagged_as_zip() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/backup.zip"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(
                    "Please install PK enterprise edition before restoring backups.",
                ),
            )
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let only_zip: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/backup.zip")
            .collect();

        let candidates = check_known_paths(&host, &http, &token, &only_zip)
            .await
            .expect("request should succeed");
        assert!(
            candidates.is_empty(),
            "printable \"PK\" prose must not match ZIP magic, got {:?}",
            paths_of(&candidates)
        );
    }

    /// A target can send a body of any size. One over the cap is refused
    /// outright: the first bytes of a body we declined to read in full are
    /// never matched against a fingerprint, even when they are a genuine ZIP
    /// header, because a truncated body must not be treated as the whole.
    #[tokio::test]
    async fn a_body_over_the_cap_is_refused_not_matched_on_its_first_bytes() {
        let mut body = vec![0x50u8, 0x4B, 0x03, 0x04];
        body.resize(colonia_common::http_body::MAX_TARGET_BODY_BYTES + 1, 0);
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/backup.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let only_zip: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/backup.zip")
            .collect();
        assert_eq!(only_zip.len(), 1, "the ZIP fingerprint must exist");

        let candidates = check_known_paths(&host, &Client::new(), &token, &only_zip)
            .await
            .expect("an oversized body skips that path, it does not abort the sweep");
        assert!(
            candidates.is_empty(),
            "an oversized body must not be flagged, got {:?}",
            paths_of(&candidates)
        );
    }

    #[tokio::test]
    async fn real_zip_local_file_header_magic_is_flagged() {
        let mock_server = MockServer::start().await;
        let mut zip_body = vec![0x50u8, 0x4B, 0x03, 0x04];
        zip_body.extend_from_slice(b"\x14\x00\x00\x00dummy-archive");
        Mock::given(method("GET"))
            .and(path("/backup.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(zip_body))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let only_zip: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/backup.zip")
            .collect();

        let candidates = check_known_paths(&host, &http, &token, &only_zip)
            .await
            .expect("request should succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::ExposedBackupFile
        );
        assert_eq!(candidates[0].confidence, Confidence::Confirmed);
    }

    #[tokio::test]
    async fn realistic_compressed_zip_body_is_flagged_via_raw_bytes() {
        // Real PKZIP from Compress-Archive: hundreds of bytes, not valid UTF-8
        // after the local-file header. Proves we match on response.bytes(), not
        // a lossy UTF-8 decode that would corrupt the compressed stream.
        const REAL_ZIP: &[u8] = include_bytes!("../../../fixtures/known-paths/sample-backup.zip");
        assert!(
            REAL_ZIP.len() > 200,
            "fixture zip must be a realistic multi-hundred-byte archive, got {}",
            REAL_ZIP.len()
        );
        assert_eq!(&REAL_ZIP[..4], &[0x50, 0x4B, 0x03, 0x04]);
        assert!(
            REAL_ZIP.iter().any(|&b| b >= 0x80),
            "fixture zip must contain high bytes from compression (non-ASCII)"
        );

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/backup.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(REAL_ZIP.to_vec()))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let only_zip: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/backup.zip")
            .collect();

        let candidates = check_known_paths(&host, &http, &token, &only_zip)
            .await
            .expect("request should succeed");
        assert_eq!(
            candidates.len(),
            1,
            "realistic ZIP body must be detected via raw-byte magic"
        );
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::ExposedBackupFile
        );
    }

    // ---- plausible-but-wrong (mirror exposed-git discipline) ------------

    #[tokio::test]
    async fn page_that_merely_mentions_actuator_is_not_flagged() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/actuator/health"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<html><body>Read our actuator documentation and backup guide.</body></html>",
            ))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let only_actuator: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/actuator/health")
            .collect();

        let candidates = check_known_paths(&host, &http, &token, &only_actuator)
            .await
            .expect("request should succeed");
        assert!(
            candidates.is_empty(),
            "a page that merely mentions \"actuator\" must not match, got {:?}",
            paths_of(&candidates)
        );
    }

    #[tokio::test]
    async fn page_that_merely_mentions_backup_is_not_flagged() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/backup.sql.bak"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<html><body>Please download a backup from the admin console.</body></html>",
            ))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let only_backup: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/backup.sql.bak")
            .collect();

        let candidates = check_known_paths(&host, &http, &token, &only_backup)
            .await
            .expect("request should succeed");
        assert!(
            candidates.is_empty(),
            "a page that merely mentions \"backup\" must not match, got {:?}",
            paths_of(&candidates)
        );
    }

    #[tokio::test]
    async fn status_200_alone_without_body_signature_is_never_flagged() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.env"))
            .respond_with(ResponseTemplate::new(200).set_body_string("hello world"))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let only_env: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/.env")
            .collect();

        let candidates = check_known_paths(&host, &http, &token, &only_env)
            .await
            .expect("request should succeed");
        assert!(
            candidates.is_empty(),
            "HTTP 200 without the dotenv body markers must not flag, got {:?}",
            paths_of(&candidates)
        );
    }

    #[tokio::test]
    async fn real_dotenv_body_on_expected_path_is_flagged() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.env"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "APP_ENV=local\nAPI_KEY=dummy-not-real-12345\nDATABASE_URL=postgres://x\n",
            ))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let only_env: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/.env")
            .collect();

        let candidates = check_known_paths(&host, &http, &token, &only_env)
            .await
            .expect("request should succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::ExposedSecretFile
        );
        assert_eq!(
            candidates[0].confidence,
            Confidence::Confirmed,
            "Val A unambiguous dummy API_KEY must stay Confirmed"
        );
        assert!(
            candidates[0]
                .finding_draft
                .evidence
                .extra
                .get("triage_context")
                .is_none(),
            "Confirmed dotenv must not attach triage_context"
        );
    }

    #[tokio::test]
    async fn dotenv_obvious_placeholder_value_is_needs_proof() {
        use colonia_common::triage_contract::TriageContext;
        use serde_json::json;

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/env-placeholder"))
            .respond_with(ResponseTemplate::new(200).set_body_string(include_str!(
                "../../../fixtures/secret-ambiguous/env-placeholder"
            )))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let only: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/env-placeholder")
            .collect();
        assert_eq!(
            only.len(),
            1,
            "Val B placeholder fingerprint must be seeded"
        );

        let candidates = check_known_paths(&host, &http, &token, &only)
            .await
            .expect("request should succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::ExposedSecretFile
        );
        assert_eq!(
            candidates[0].confidence,
            Confidence::NeedsProof,
            "obvious placeholders must escalate to NeedsProof, not Confirmed/dismiss"
        );

        let extra = &candidates[0].finding_draft.evidence.extra;
        let ctx: TriageContext = serde_json::from_value(
            extra
                .get("triage_context")
                .cloned()
                .expect("triage_context"),
        )
        .expect("triage_context deserializes");
        assert!(
            ctx.untrusted_snippet.contains("your-key-here")
                || ctx.untrusted_snippet.contains("CHANGE_ME_IN_PROD"),
            "snippet must carry the captured placeholder value, got {:?}",
            ctx.untrusted_snippet
        );
        assert_eq!(
            ctx.technical_signal.get("ambiguity"),
            Some(&json!("placeholder_value"))
        );
        assert_eq!(ctx.vuln_class, VulnClass::ExposedSecretFile);
    }

    #[tokio::test]
    async fn dotenv_provider_shaped_value_is_needs_proof_not_auto_confirmed() {
        use colonia_common::triage_contract::TriageContext;
        use serde_json::json;

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/env-real-shaped"))
            .respond_with(ResponseTemplate::new(200).set_body_string(include_str!(
                "../../../fixtures/secret-ambiguous/env-real-shaped"
            )))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let only: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/env-real-shaped")
            .collect();
        assert_eq!(
            only.len(),
            1,
            "Val B real-shaped fingerprint must be seeded"
        );

        let candidates = check_known_paths(&host, &http, &token, &only)
            .await
            .expect("request should succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].finding_draft.vuln_class,
            VulnClass::ExposedSecretFile
        );
        assert_eq!(
            candidates[0].confidence,
            Confidence::NeedsProof,
            "sk_test_ (test-mode) must be NeedsProof — live sk_live_ would be Confirmed"
        );

        let extra = &candidates[0].finding_draft.evidence.extra;
        let ctx: TriageContext = serde_json::from_value(
            extra
                .get("triage_context")
                .cloned()
                .expect("triage_context"),
        )
        .expect("triage_context deserializes");
        assert!(
            ctx.untrusted_snippet.contains("sk_test_51COLONIAFIXTURE"),
            "snippet must carry the captured test-mode value, got {:?}",
            ctx.untrusted_snippet
        );
        assert_eq!(
            ctx.technical_signal.get("ambiguity"),
            Some(&json!("test_mode_provider_prefix"))
        );
    }

    #[tokio::test]
    async fn dotenv_live_shaped_value_is_confirmed_not_needs_proof() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.env"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "APP_ENV=local\nAPI_KEY=sk_live_51COLONIAFIXTUREm9Kx7Wp2Qn4Rv8Ty6Hb3Jc5Lf1Gd0Sa9UeZq4Ni8\nDATABASE_URL=postgres://x\n",
            ))
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec![host.as_str()]);
        let http = Client::new();
        let only_env: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/.env")
            .collect();

        let candidates = check_known_paths(&host, &http, &token, &only_env)
            .await
            .expect("request should succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].confidence,
            Confidence::Confirmed,
            "live-shaped non-placeholder must be Confirmed with high confidence"
        );
        assert!(
            candidates[0]
                .finding_draft
                .evidence
                .extra
                .get("triage_context")
                .is_none(),
            "Confirmed live-shaped dotenv must not attach triage_context"
        );
    }

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_secret_ambiguous_host_both_paths_are_needs_proof() {
        use colonia_common::triage_contract::TriageContext;

        let host = "localhost:8093";
        let token = token_for(vec![host]);
        let http = Client::new();
        let fps: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/env-placeholder" || fp.path == "/env-real-shaped")
            .collect();
        assert_eq!(fps.len(), 2);

        let candidates = check_known_paths(host, &http, &token, &fps)
            .await
            .expect("secret-ambiguous-host probe must succeed");
        assert_eq!(
            candidates.len(),
            2,
            "both Val B secret-ambiguous endpoints must flag, got {:?}",
            paths_of(&candidates)
        );
        for c in &candidates {
            let path = c
                .finding_draft
                .evidence
                .extra
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            eprintln!(
                "live secret-ambiguous {path}: confidence={:?} class={:?}",
                c.confidence, c.finding_draft.vuln_class
            );
            assert_eq!(c.finding_draft.vuln_class, VulnClass::ExposedSecretFile);
            assert_eq!(
                c.confidence,
                Confidence::NeedsProof,
                "path {path} must be NeedsProof"
            );
            let ctx: TriageContext = serde_json::from_value(
                c.finding_draft
                    .evidence
                    .extra
                    .get("triage_context")
                    .cloned()
                    .expect("triage_context"),
            )
            .expect("triage_context deserializes with no reshape");
            assert_eq!(ctx.vuln_class, VulnClass::ExposedSecretFile);
            match path {
                "/env-placeholder" => {
                    assert!(
                        ctx.untrusted_snippet.contains("your-key-here")
                            || ctx.untrusted_snippet.contains("CHANGE_ME_IN_PROD"),
                        "placeholder snippet: {:?}",
                        ctx.untrusted_snippet
                    );
                }
                "/env-real-shaped" => {
                    assert!(
                        ctx.untrusted_snippet.contains("sk_test_51COLONIAFIXTURE"),
                        "real-shaped snippet: {:?}",
                        ctx.untrusted_snippet
                    );
                }
                other => panic!("unexpected path {other}"),
            }
        }
    }

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_known_paths_dotenv_stays_confirmed() {
        let host = "localhost:8085";
        let token = token_for(vec![host]);
        let http = Client::new();
        let only_env: Vec<PathFingerprint> = DEFAULT_PATH_FINGERPRINTS
            .iter()
            .copied()
            .filter(|fp| fp.path == "/.env")
            .collect();

        let candidates = check_known_paths(host, &http, &token, &only_env)
            .await
            .expect("known-paths /.env fixture must succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].confidence, Confidence::Confirmed);
        assert!(
            candidates[0]
                .finding_draft
                .evidence
                .extra
                .get("triage_context")
                .is_none()
        );
    }

    #[tokio::test]
    async fn out_of_scope_host_is_rejected_before_any_request() {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock_server)
            .await;

        let host = mock_server.address().to_string();
        let token = token_for(vec!["totally-different.example.com"]);
        let http = Client::new();

        let err = check_known_paths(&host, &http, &token, DEFAULT_PATH_FINGERPRINTS)
            .await
            .expect_err("out-of-scope host must fail assert_in_scope");
        let _ = err;
        let received = mock_server.received_requests().await.unwrap();
        assert!(received.is_empty());
    }
}
