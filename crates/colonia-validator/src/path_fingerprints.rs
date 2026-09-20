//! Known-path fingerprint database.
//!
//! Compiled-in substring markers for "this HTTP path looks like a real
//! instance of product / file class X". Used by [`super::known_paths`] so
//! Colonia can confirm exposures against local fixtures (or in-scope hosts)
//! without depending on request-varying bytes.
//!
//! # Provenance
//! Product fingerprints (phpMyAdmin, Swagger UI, Spring Boot Actuator
//! compact health JSON, nginx autoindex markers) were captured from real
//! current instances or documented live responses — see
//! `fixtures/known-paths/*.SOURCE.txt`. Dummy `.env` / backup bodies use
//! multi-marker signatures so a page that merely *mentions* those words
//! cannot match.
//!
//! phpMyAdmin rotates CSRF `token` / `set_session` per GET; the fixture
//! freezes those to zeros for SHA-256 integrity. Scanner signatures use
//! stable markers only ([`PHPMYADMIN_BODY_SIGNATURE`] + extras).

use colonia_common::validator_contract::PathFingerprint;

/// Primary `body_signature` for the phpMyAdmin [`PathFingerprint`] entry.
pub const PHPMYADMIN_BODY_SIGNATURE: &str = "<title>phpMyAdmin</title>";

const PHPMYADMIN_EXTRA_BODY_SIGNATURES: &[&str] = &[
    r#"name="pma_username""#,
    r#"name="pma_password""#,
    r#"version:""#,
];

const DOTENV_EXTRA: &[&str] = &["APP_ENV=", "DATABASE_URL="];
const SQL_BACKUP_EXTRA: &[&str] = &["CREATE TABLE", "INSERT INTO"];
const ACTUATOR_EXTRA: &[&str] = &[]; // compact default health is a single marker
const SWAGGER_EXTRA: &[&str] = &[r#"id="swagger-ui""#, "swagger-ui-bundle.js"];
const OPENAPI_EXTRA: &[&str] = &[r#""openapi""#, r#""paths""#];
const LISTING_EXTRA: &[&str] = &["<hr><pre>", "</pre><hr>"];

/// The default known-path fingerprint table.
///
/// Paths that the Milestone 2 `known-paths-host` fixture serves are exercised
/// by integration tests. Additional common naming patterns (`.env.*`, `.zip`,
/// editor swap files, `/api-docs`) are seeded so the checker is ready for
/// real hosts without inventing signatures from memory for products we could
/// capture — OpenAPI JSON markers match springdoc's usual `/api-docs` body.
pub const DEFAULT_PATH_FINGERPRINTS: &[PathFingerprint] = &[
    // ---- secret / config files ----
    PathFingerprint {
        path: "/.env",
        service_name: "dotenv",
        http_status: Some(200),
        body_signature: "API_KEY=",
        extra_body_signatures: DOTENV_EXTRA,
    },
    PathFingerprint {
        path: "/.env.local",
        service_name: "dotenv-local",
        http_status: Some(200),
        body_signature: "API_KEY=",
        extra_body_signatures: DOTENV_EXTRA,
    },
    PathFingerprint {
        path: "/.env.production",
        service_name: "dotenv-production",
        http_status: Some(200),
        body_signature: "API_KEY=",
        extra_body_signatures: DOTENV_EXTRA,
    },
    // ---- backups / swap ----
    PathFingerprint {
        path: "/backup.sql.bak",
        service_name: "sql-backup",
        http_status: Some(200),
        body_signature: "CREATE TABLE",
        extra_body_signatures: SQL_BACKUP_EXTRA,
    },
    PathFingerprint {
        path: "/backup.zip",
        service_name: "zip-backup",
        http_status: Some(200),
        // PK\x03\x04 is the ZIP local-file magic; as text this is the printable
        // "PK" prefix scanners commonly look for on a mis-served archive.
        body_signature: "PK",
        extra_body_signatures: &[],
    },
    PathFingerprint {
        path: "/index.html~",
        service_name: "editor-swap",
        http_status: Some(200),
        body_signature: "<html",
        extra_body_signatures: &["</html>"],
    },
    // ---- management / admin ----
    // Compact Spring Boot default health (show-details=never). Provenance:
    // fixtures/known-paths/actuator-health.SOURCE.txt.
    PathFingerprint {
        path: "/actuator/health",
        service_name: "Spring Boot Actuator",
        http_status: Some(200),
        body_signature: r#"{"status":"UP"}"#,
        extra_body_signatures: ACTUATOR_EXTRA,
    },
    PathFingerprint {
        path: "/phpmyadmin/",
        service_name: "phpMyAdmin",
        http_status: Some(200),
        body_signature: PHPMYADMIN_BODY_SIGNATURE,
        extra_body_signatures: PHPMYADMIN_EXTRA_BODY_SIGNATURES,
    },
    // ---- API docs ----
    // Live-captured swagger-ui index.html. Provenance:
    // fixtures/known-paths/swagger-ui.SOURCE.txt.
    PathFingerprint {
        path: "/swagger-ui.html",
        service_name: "Swagger UI",
        http_status: Some(200),
        body_signature: "<title>Swagger UI</title>",
        extra_body_signatures: SWAGGER_EXTRA,
    },
    PathFingerprint {
        path: "/api-docs",
        service_name: "OpenAPI docs",
        http_status: Some(200),
        body_signature: r#""openapi""#,
        extra_body_signatures: OPENAPI_EXTRA,
    },
    // ---- directory listing ----
    // nginx autoindex only (fixture: /listing/ with autoindex on). The
    // `<hr><pre>` / `</pre><hr>` sandwich is nginx's markup; Apache's
    // FancyIndexing / autoindex HTML does not use this shape — do not treat
    // this fingerprint as covering Apache.
    PathFingerprint {
        path: "/listing/",
        service_name: "Directory listing",
        http_status: Some(200),
        body_signature: "Index of",
        extra_body_signatures: LISTING_EXTRA,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    const FROZEN_FIXTURE_TOKEN: &str = "00000000000000000000000000000000";

    fn phpmyadmin_fingerprint() -> &'static PathFingerprint {
        DEFAULT_PATH_FINGERPRINTS
            .iter()
            .find(|fp| fp.service_name == "phpMyAdmin")
            .expect("phpMyAdmin PathFingerprint must be present")
    }

    fn phpmyadmin_shaped_html(csrf_token: &str, set_session: &str) -> String {
        assert_eq!(csrf_token.len(), 32, "phpMyAdmin tokens are 32 hex chars");
        assert_eq!(
            set_session.len(),
            32,
            "phpMyAdmin set_session is 32 hex chars"
        );
        assert_ne!(
            csrf_token, FROZEN_FIXTURE_TOKEN,
            "synthetic CSRF token must not be the frozen fixture value"
        );
        assert_ne!(
            set_session, FROZEN_FIXTURE_TOKEN,
            "synthetic set_session must not be the frozen fixture value"
        );
        format!(
            r#"<!doctype html>
<html lang="en" dir="ltr">
<head>
  <meta charset="utf-8">
  <title>phpMyAdmin</title>
</head>
<body>
<script>
CommonParams.setAll({{token:"{csrf_token}",version:"5.2.3",auth_type:"cookie"}});
</script>
<input type="hidden" name="token" value="{csrf_token}">
<input type="hidden" name="set_session" value="{set_session}">
<input type="text" name="pma_username" id="input_username" value="">
<input type="password" name="pma_password" id="input_password" value="">
</body>
</html>
"#
        )
    }

    #[test]
    fn phpmyadmin_body_signature_is_the_stable_title_marker() {
        let fp = phpmyadmin_fingerprint();
        assert_eq!(fp.body_signature, PHPMYADMIN_BODY_SIGNATURE);
        assert_eq!(fp.body_signature, "<title>phpMyAdmin</title>");
        assert!(!fp.body_signature.contains(FROZEN_FIXTURE_TOKEN));
        for extra in fp.extra_body_signatures {
            assert!(!extra.contains(FROZEN_FIXTURE_TOKEN));
        }
    }

    #[test]
    fn phpmyadmin_signature_matches_two_bodies_with_distinct_nonzero_csrf_tokens() {
        let fp = phpmyadmin_fingerprint();
        const TOKEN_A: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        const SESSION_A: &str = "11111111111111111111111111111111";
        const TOKEN_B: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        const SESSION_B: &str = "22222222222222222222222222222222";

        let body_a = phpmyadmin_shaped_html(TOKEN_A, SESSION_A);
        let body_b = phpmyadmin_shaped_html(TOKEN_B, SESSION_B);
        assert_ne!(body_a, body_b);
        assert!(fp.matches_body(&body_a));
        assert!(fp.matches_body(&body_b));
    }

    #[test]
    fn phpmyadmin_signature_also_matches_the_frozen_fixture_snapshot() {
        let fp = phpmyadmin_fingerprint();
        let fixture = include_str!("../../../fixtures/known-paths/phpmyadmin-index.html");
        assert!(fp.matches_body(fixture));
        assert!(fixture.contains(FROZEN_FIXTURE_TOKEN));
        assert!(!fp.body_signature.contains(FROZEN_FIXTURE_TOKEN));
    }

    #[test]
    fn phpmyadmin_signature_rejects_a_page_that_only_mentions_the_product_name() {
        let fp = phpmyadmin_fingerprint();
        let decoy = r#"<html><head><title>Docs</title></head>
<body>Install phpMyAdmin from the wiki. CSRF token="a1b2c3d4e5f60718293a4b5c6d7e8f90"</body></html>"#;
        assert!(!fp.matches_body(decoy));
    }

    #[test]
    fn fixture_bodies_match_their_seeded_fingerprints() {
        let cases: &[(&str, &str)] = &[
            (
                "dotenv",
                include_str!("../../../fixtures/known-paths/dot-env"),
            ),
            (
                "sql-backup",
                include_str!("../../../fixtures/known-paths/backup.sql.bak"),
            ),
            (
                "Spring Boot Actuator",
                include_str!("../../../fixtures/known-paths/actuator-health.json"),
            ),
            (
                "Swagger UI",
                include_str!("../../../fixtures/known-paths/swagger-ui.html"),
            ),
        ];
        for (service, body) in cases {
            let fp = DEFAULT_PATH_FINGERPRINTS
                .iter()
                .find(|fp| fp.service_name == *service)
                .unwrap_or_else(|| panic!("missing fingerprint for {service}"));
            assert!(
                fp.matches_body(body),
                "{service} fixture body must match its seeded signature"
            );
        }
    }

    #[test]
    fn seeded_table_covers_required_path_families() {
        let paths: Vec<&str> = DEFAULT_PATH_FINGERPRINTS.iter().map(|fp| fp.path).collect();
        for required in [
            "/.env",
            "/.env.local",
            "/.env.production",
            "/backup.sql.bak",
            "/backup.zip",
            "/index.html~",
            "/actuator/health",
            "/phpmyadmin/",
            "/swagger-ui.html",
            "/api-docs",
            "/listing/",
        ] {
            assert!(
                paths.contains(&required),
                "DEFAULT_PATH_FINGERPRINTS missing {required}"
            );
        }
    }
}
