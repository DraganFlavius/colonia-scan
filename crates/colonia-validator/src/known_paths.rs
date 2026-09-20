//! Known-path exposure checks (Milestone 2 Mechanism 2).
//!
//! A data-driven complement to [`crate::check_exposed_git`]: that Milestone 1
//! check stays specialized (`.git/HEAD` + optional `.git/config`) and is
//! **not** rewritten here. This module walks a [`PathFingerprint`] table,
//! GETs each path once the host is in scope, and flags only when **status
//! (if specified) and body signature both agree** — the same discipline as
//! [`crate::check_takeover`]. A generic 200/404 alone never produces a
//! candidate.

use chrono::Utc;
use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::validator_contract::{Candidate, Confidence, PathFingerprint};
use reqwest::Client;
use uuid::Uuid;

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

        let body = match response.bytes().await {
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
        let (vuln_class, severity) = classify(fp);
        out.push(Candidate {
            finding_draft: Finding {
                id: Uuid::new_v4(),
                target: host.to_string(),
                vuln_class,
                severity,
                discovered_at: Utc::now(),
                evidence: Evidence {
                    raw_request: Some(format!("GET {url}")),
                    raw_response: Some(truncate_for_evidence(&body_for_evidence)),
                    extra: serde_json::json!({
                        "path": fp.path,
                        "service_name": fp.service_name,
                        "http_status": status,
                        "matched_body_signature": fp.body_signature,
                        "matched_extra_body_signatures": fp.extra_body_signatures,
                        "matched_body_magic": fp.body_magic.map(|m| {
                            m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
                        }),
                    }),
                },
            },
            confidence: Confidence::Confirmed,
        });
    }

    Ok(out)
}

fn classify(fp: &PathFingerprint) -> (VulnClass, Severity) {
    match fp.service_name {
        "dotenv" | "dotenv-local" | "dotenv-production" => {
            (VulnClass::ExposedSecretFile, Severity::Critical)
        }
        "sql-backup" | "zip-backup" => (VulnClass::ExposedBackupFile, Severity::High),
        "Spring Boot Actuator" | "phpMyAdmin" => (VulnClass::ExposedAdminPanel, Severity::High),
        "Swagger UI" | "OpenAPI docs" => (VulnClass::ExposedApiDocumentation, Severity::Medium),
        "Directory listing" => (VulnClass::DirectoryListingEnabled, Severity::Medium),
        other => {
            // Unknown service_name in a compiled-in table is a programming
            // error; surface as High ExposedAdminPanel rather than silently
            // dropping the confirmed hit.
            tracing::error!(
                service_name = other,
                path = fp.path,
                "PathFingerprint service_name has no VulnClass mapping; defaulting to ExposedAdminPanel"
            );
            (VulnClass::ExposedAdminPanel, Severity::High)
        }
    }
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
    use chrono::Duration;
    use colonia_common::scope::generate_dev_keypair;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn token_for(domains: Vec<&str>) -> ScopeToken {
        let signing_key = generate_dev_keypair();
        let issued_at = Utc::now();
        let expires_at = issued_at + Duration::hours(1);
        ScopeToken::sign_new(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            &signing_key,
        )
    }

    fn fixture_tests_enabled() -> bool {
        if std::env::var("COLONIA_VALIDATOR_FIXTURE_TESTS").is_err() {
            eprintln!(
                "skipping: set COLONIA_VALIDATOR_FIXTURE_TESTS=1 with the fixture stack running \
                 (docker compose -f fixtures/docker-compose.yml up -d) to run this test"
            );
            return false;
        }
        true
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

    #[tokio::test]
    async fn fixture_known_paths_host_flags_each_simulated_fingerprint() {
        if !fixture_tests_enabled() {
            return;
        }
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
        assert_eq!(candidates[0].confidence, Confidence::Confirmed);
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
