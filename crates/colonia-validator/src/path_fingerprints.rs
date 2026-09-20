//! Known-path fingerprint database.
//!
//! These are compiled-in substring markers for "this HTTP path looks like
//! a real instance of product X", used so Colonia can confirm a known-path
//! finding against a local fixture (or a live in-scope host) without
//! depending on request-varying bytes.
//!
//! phpMyAdmin's login page rotates a CSRF `token` and a `set_session`
//! value on every GET. The checked-in fixture freezes those to zeros so
//! `fixtures/verify.sh` can SHA-256 the snapshot; that freeze is fixture
//! integrity, **not** the scanner signature. [`PHPMYADMIN_BODY_SIGNATURE`]
//! and the extra markers below are the stable product surface.

use colonia_common::validator_contract::PathFingerprint;

/// Primary `body_signature` for the phpMyAdmin [`PathFingerprint`] entry.
/// Stable across CSRF rotation; present on the live-captured 5.2.3 login
/// page and on any phpMyAdmin-shaped response that still uses that title.
pub const PHPMYADMIN_BODY_SIGNATURE: &str = "<title>phpMyAdmin</title>";

/// Extra stable markers required in addition to
/// [`PHPMYADMIN_BODY_SIGNATURE`]. The version check is the `version:"`
/// *format* phpMyAdmin emits in `CommonParams.setAll`, not a pinned
/// `5.2.3` — a 5.2.4 login page must still match.
const PHPMYADMIN_EXTRA_BODY_SIGNATURES: &[&str] = &[
    r#"name="pma_username""#,
    r#"name="pma_password""#,
    r#"version:""#,
];

/// The default known-path fingerprint table.
pub const DEFAULT_PATH_FINGERPRINTS: &[PathFingerprint] = &[PathFingerprint {
    path: "/phpmyadmin/",
    service_name: "phpMyAdmin",
    http_status: Some(200),
    body_signature: PHPMYADMIN_BODY_SIGNATURE,
    extra_body_signatures: PHPMYADMIN_EXTRA_BODY_SIGNATURES,
}];

#[cfg(test)]
mod tests {
    use super::*;

    /// Frozen CSRF/session value used only inside `phpmyadmin-index.html` so
    /// the fixture SHA-256 is deterministic. Must never appear in
    /// [`PathFingerprint::body_signature`].
    const FROZEN_FIXTURE_TOKEN: &str = "00000000000000000000000000000000";

    fn phpmyadmin_fingerprint() -> &'static PathFingerprint {
        DEFAULT_PATH_FINGERPRINTS
            .iter()
            .find(|fp| fp.service_name == "phpMyAdmin")
            .expect("phpMyAdmin PathFingerprint must be present")
    }

    /// Two live-shaped phpMyAdmin login pages, identical except for
    /// distinct non-zero CSRF `token` / `set_session` values.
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
        assert!(
            !fp.body_signature.contains(FROZEN_FIXTURE_TOKEN),
            "body_signature must not be the frozen CSRF fixture token, got {:?}",
            fp.body_signature
        );
        for extra in fp.extra_body_signatures {
            assert!(
                !extra.contains(FROZEN_FIXTURE_TOKEN),
                "extra marker {extra:?} must not be the frozen CSRF fixture token"
            );
        }
    }

    #[test]
    fn phpmyadmin_signature_matches_two_bodies_with_distinct_nonzero_csrf_tokens() {
        let fp = phpmyadmin_fingerprint();

        // Plausible 32-hex CSRF values, both non-zero, both different from
        // the frozen fixture token and from each other.
        const TOKEN_A: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        const SESSION_A: &str = "11111111111111111111111111111111";
        const TOKEN_B: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        const SESSION_B: &str = "22222222222222222222222222222222";

        let body_a = phpmyadmin_shaped_html(TOKEN_A, SESSION_A);
        let body_b = phpmyadmin_shaped_html(TOKEN_B, SESSION_B);

        assert_ne!(body_a, body_b, "the two synthetic bodies must differ");
        assert!(
            body_a.contains(TOKEN_A) && body_b.contains(TOKEN_B),
            "each synthetic body must carry its own CSRF token"
        );
        assert!(
            !body_a.contains(FROZEN_FIXTURE_TOKEN) && !body_b.contains(FROZEN_FIXTURE_TOKEN),
            "synthetic bodies must not include the frozen fixture token"
        );

        assert!(
            fp.matches_body(&body_a),
            "phpMyAdmin PathFingerprint must match synthetic body A (token {TOKEN_A})"
        );
        assert!(
            fp.matches_body(&body_b),
            "phpMyAdmin PathFingerprint must match synthetic body B (token {TOKEN_B})"
        );
    }

    #[test]
    fn phpmyadmin_signature_also_matches_the_frozen_fixture_snapshot() {
        let fp = phpmyadmin_fingerprint();
        let fixture = include_str!("../../../fixtures/known-paths/phpmyadmin-index.html");
        assert!(
            fp.matches_body(fixture),
            "live-captured fixture must still match the stable signature"
        );
        // The fixture *does* contain the frozen zeros — that's its
        // determinism trick — but matching must not *require* them.
        assert!(
            fixture.contains(FROZEN_FIXTURE_TOKEN),
            "test setup: fixture snapshot is supposed to contain the frozen token"
        );
        assert!(!fp.body_signature.contains(FROZEN_FIXTURE_TOKEN));
    }

    #[test]
    fn phpmyadmin_signature_rejects_a_page_that_only_mentions_the_product_name() {
        let fp = phpmyadmin_fingerprint();
        let decoy = r#"<html><head><title>Docs</title></head>
<body>Install phpMyAdmin from the wiki. CSRF token="a1b2c3d4e5f60718293a4b5c6d7e8f90"</body></html>"#;
        assert!(
            !fp.matches_body(decoy),
            "a page that merely mentions phpMyAdmin must not match"
        );
    }
}
