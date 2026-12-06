//! Classification helpers for dotenv-shaped [`VulnClass::ExposedSecretFile`]
//! hits inside [`crate::check_known_paths`] only.
//!
//! # Confidence boundary (Val B)
//! After a dotenv fingerprint matches, this module inspects captured
//! assignment *values* (e.g. following `API_KEY=`). It is **not** a full
//! "is this a real secret?" oracle — it only routes:
//!
//! | Value shape | Confidence | Why |
//! |---|---|---|
//! | Obvious placeholder needles (see [`DOTENV_PLACEHOLDER_NEEDLES`]) | [`Confidence::NeedsProof`] | Ambiguous / documentation junk — triage decides reject vs keep |
//! | Explicitly lower-stakes / test-mode provider prefixes (see [`DOTENV_TEST_MODE_PREFIXES`]) | [`NeedsProof`] | Looks credential-shaped but is test-mode — worth a closer look, not auto-confirmed |
//! | Live / production-shaped provider prefixes (see [`DOTENV_LIVE_PROVIDER_PREFIXES`]) with **no** placeholder needle | [`Confidence::Confirmed`] | High-confidence exposure of a live-looking credential — not "ambiguous" |
//! | Everything else (e.g. Val A `dummy-not-real-12345`) | [`Confirmed`] | Unambiguous non-placeholder dummy; no triage escalation |
//!
//! **Backwards on purpose vs an earlier draft that sent every provider
//! prefix (including `sk_live_`) to NeedsProof.** Live-shaped values with
//! no placeholder signal are *not* ambiguous — they are the high-confidence
//! case. NeedsProof is reserved for genuine ambiguity (placeholders and
//! test-mode prefixes).

use colonia_common::finding::VulnClass;
use colonia_common::triage_contract::TriageContext;
use colonia_common::validator_contract::Confidence;
use serde_json::{Value, json};

/// Case-insensitive substrings that mark an assignment value as an obvious
/// documentation / template placeholder.
///
/// Curated short list (deliberately NOT a full "is this a secret?" oracle).
/// Intentionally **omitted**: `dummy`, `not-real` — Val A's unambiguous
/// fixture uses `dummy-not-real-12345` and must stay [`Confidence::Confirmed`].
pub const DOTENV_PLACEHOLDER_NEEDLES: &[&str] = &[
    "your-",
    "your_",
    "changeme",
    "change_me",
    "xxx",
    "example",
    "sample",
    "placeholder",
    "insert_",
    "replace_me",
    "todo",
];

/// Provider prefixes that are explicitly **test-mode / lower-stakes**.
/// Matching one (and no placeholder needle) → [`Confidence::NeedsProof`].
///
/// These look credential-shaped but are not production live keys; triage
/// should take a closer look rather than auto-confirming.
pub const DOTENV_TEST_MODE_PREFIXES: &[&str] = &["sk_test_", "pk_test_", "rk_test_"];

/// Provider prefixes that look like **live / production** credentials.
/// Matching one with **no** placeholder needle → [`Confidence::Confirmed`]
/// (high confidence). These are documented so the boundary is explicit;
/// they are **not** consulted by the NeedsProof path.
pub const DOTENV_LIVE_PROVIDER_PREFIXES: &[&str] = &[
    "sk_live_",
    "rk_live_",
    "pk_live_",
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "AIza",
];

/// Assignment keys whose values we inspect for placeholder / test-mode shape.
const SECRET_ASSIGNMENT_KEYS: &[&str] = &[
    "API_KEY",
    "SECRET",
    "PASSWORD",
    "TOKEN",
    "ACCESS_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "STRIPE_SECRET_KEY",
    "OPENAI_API_KEY",
];

/// One captured `KEY=value` from a dotenv-shaped body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedAssignment {
    pub key: String,
    pub value: String,
}

/// Parse secret-like assignments from a dotenv / env-file body.
pub fn capture_secret_assignments(body: &str) -> Vec<CapturedAssignment> {
    let mut out = Vec::new();
    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !is_secret_assignment_key(key) {
            continue;
        }
        let value = value
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_string();
        if value.is_empty() {
            continue;
        }
        out.push(CapturedAssignment {
            key: key.to_string(),
            value,
        });
    }
    out
}

fn is_secret_assignment_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    SECRET_ASSIGNMENT_KEYS.iter().any(|k| upper == *k)
        || upper.ends_with("_KEY")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_PASSWORD")
}

fn value_has_prefix(value: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| {
        value.len() >= prefix.len() && value[..prefix.len()].eq_ignore_ascii_case(prefix)
    })
}

/// `true` when `value` matches a curated placeholder needle.
pub fn value_looks_like_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    DOTENV_PLACEHOLDER_NEEDLES
        .iter()
        .any(|needle| lower.contains(needle))
}

/// `true` when `value` starts with a curated **test-mode** provider prefix.
pub fn value_looks_test_mode(value: &str) -> bool {
    value_has_prefix(value, DOTENV_TEST_MODE_PREFIXES)
}

/// `true` when `value` starts with a curated **live / production** provider prefix.
pub fn value_looks_live_provider(value: &str) -> bool {
    value_has_prefix(value, DOTENV_LIVE_PROVIDER_PREFIXES)
}

/// Why an `ExposedSecretFile` dotenv hit was routed to NeedsProof (if so).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DotenvAmbiguityReason {
    PlaceholderValue,
    /// Test-mode / lower-stakes provider prefix (e.g. `sk_test_`), not live.
    TestModeProviderPrefix,
}

/// Classify confidence for an `ExposedSecretFile` body after fingerprints matched.
///
/// See the module-level confidence boundary table. Placeholder wins over
/// provider shape when both could apply.
pub fn classify_dotenv_secret_exposure(
    body: &str,
) -> (
    Confidence,
    Option<DotenvAmbiguityReason>,
    Vec<CapturedAssignment>,
) {
    let captured = capture_secret_assignments(body);
    if captured
        .iter()
        .any(|a| value_looks_like_placeholder(&a.value))
    {
        return (
            Confidence::NeedsProof,
            Some(DotenvAmbiguityReason::PlaceholderValue),
            captured,
        );
    }
    if captured.iter().any(|a| value_looks_test_mode(&a.value)) {
        return (
            Confidence::NeedsProof,
            Some(DotenvAmbiguityReason::TestModeProviderPrefix),
            captured,
        );
    }
    // Live / production-shaped prefixes (and everything else, including Val A
    // dummy) → Confirmed. Explicit live check documents the boundary: these
    // are high-confidence exposures, not ambiguous triage fodder.
    if captured.iter().any(|a| value_looks_live_provider(&a.value)) {
        return (Confidence::Confirmed, None, captured);
    }
    (Confidence::Confirmed, None, captured)
}

/// Build a [`TriageContext`] for a NeedsProof dotenv hit.
pub fn dotenv_triage_context(
    path: &str,
    body: &str,
    captured: &[CapturedAssignment],
    reason: DotenvAmbiguityReason,
    content_type: Option<&str>,
    status: u16,
) -> TriageContext {
    let snippet = if captured.is_empty() {
        body.chars().take(400).collect::<String>()
    } else {
        captured
            .iter()
            .map(|a| format!("{}={}", a.key, a.value))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let reason_label = match reason {
        DotenvAmbiguityReason::PlaceholderValue => "placeholder_value",
        DotenvAmbiguityReason::TestModeProviderPrefix => "test_mode_provider_prefix",
    };
    let hint = match reason {
        DotenvAmbiguityReason::PlaceholderValue => {
            "Captured assignment looks like a documentation placeholder; triage should reject unless a live credential is also present"
        }
        DotenvAmbiguityReason::TestModeProviderPrefix => {
            "Captured assignment uses a test-mode provider prefix; triage should decide confirm vs reject — validator does not auto-confirm test keys"
        }
    };
    let technical_signal = json!({
        "fingerprint": "dotenv_assignment",
        "path": path,
        "status": status,
        "content_type": content_type,
        "ambiguity": reason_label,
        "captured_keys": captured.iter().map(|a| a.key.as_str()).collect::<Vec<_>>(),
    });
    TriageContext {
        vuln_class: VulnClass::ExposedSecretFile,
        untrusted_snippet: snippet,
        technical_signal,
        hint: Some(hint.to_string()),
    }
}

/// Merge base known-path `extra` with triage packaging when NeedsProof.
pub fn merge_needs_proof_extra(base: Value, triage: &TriageContext) -> Value {
    let mut map = base.as_object().cloned().unwrap_or_default();
    map.insert(
        "triage_context".into(),
        serde_json::to_value(triage).unwrap_or(Value::Null),
    );
    map.insert(
        "untrusted_snippet".into(),
        json!(triage.untrusted_snippet.clone()),
    );
    map.insert("technical_signal".into(), triage.technical_signal.clone());
    map.insert("hint".into(), json!(triage.hint.clone()));
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the validator treats as a placeholder and what the egress layer
    /// tells the triage model are placeholder words must be the same list, or
    /// the model is told something the validator did not decide.
    #[test]
    fn the_needles_equal_the_ones_egress_describes_values_with() {
        assert_eq!(
            DOTENV_PLACEHOLDER_NEEDLES,
            colonia_common::egress::PLACEHOLDER_NEEDLES
        );
    }

    #[test]
    fn placeholder_needles_match_fixture_values() {
        assert!(value_looks_like_placeholder("your-key-here"));
        assert!(value_looks_like_placeholder("CHANGE_ME_IN_PROD"));
        assert!(value_looks_like_placeholder("xxx"));
        assert!(!value_looks_like_placeholder("dummy-not-real-12345"));
    }

    #[test]
    fn test_mode_vs_live_prefix_split() {
        assert!(value_looks_test_mode(
            "sk_test_51COLONIAFIXTUREm9Kx7Wp2Qn4Rv8Ty6Hb3Jc5Lf1Gd0Sa9UeZq4Ni8"
        ));
        assert!(!value_looks_live_provider(
            "sk_test_51COLONIAFIXTUREm9Kx7Wp2Qn4Rv8Ty6Hb3Jc5Lf1Gd0Sa9UeZq4Ni8"
        ));
        assert!(value_looks_live_provider(
            "sk_live_51COLONIAFIXTUREm9Kx7Wp2Qn4Rv8Ty6Hb3Jc5Lf1Gd0Sa9UeZq4Ni8"
        ));
        assert!(!value_looks_test_mode(
            "sk_live_51COLONIAFIXTUREm9Kx7Wp2Qn4Rv8Ty6Hb3Jc5Lf1Gd0Sa9UeZq4Ni8"
        ));
        assert!(!value_looks_test_mode("dummy-not-real-12345"));
    }

    #[test]
    fn classify_placeholder_and_test_mode_need_proof_live_and_val_a_confirmed() {
        let (c, r, _) = classify_dotenv_secret_exposure(
            "APP_ENV=local\nAPI_KEY=dummy-not-real-12345\nDATABASE_URL=postgres://x\n",
        );
        assert_eq!(c, Confidence::Confirmed);
        assert!(r.is_none());

        let (c, r, caps) = classify_dotenv_secret_exposure(
            "APP_ENV=local\nAPI_KEY=your-key-here\nDATABASE_URL=postgres://x\n",
        );
        assert_eq!(c, Confidence::NeedsProof);
        assert_eq!(r, Some(DotenvAmbiguityReason::PlaceholderValue));
        assert_eq!(caps[0].value, "your-key-here");

        let (c, r, _) = classify_dotenv_secret_exposure(
            "API_KEY=sk_test_51COLONIAFIXTUREm9Kx7Wp2Qn4Rv8Ty6Hb3Jc5Lf1Gd0Sa9UeZq4Ni8\n",
        );
        assert_eq!(c, Confidence::NeedsProof);
        assert_eq!(r, Some(DotenvAmbiguityReason::TestModeProviderPrefix));

        let (c, r, _) = classify_dotenv_secret_exposure(
            "API_KEY=sk_live_51COLONIAFIXTUREm9Kx7Wp2Qn4Rv8Ty6Hb3Jc5Lf1Gd0Sa9UeZq4Ni8\n",
        );
        assert_eq!(
            c,
            Confidence::Confirmed,
            "live-shaped non-placeholder must be Confirmed, not NeedsProof"
        );
        assert!(r.is_none());

        // Isolated AKIA → Confirmed (never reaches triage). Same AKIA plus a
        // sibling secret ending in AWS-docs EXAMPLEKEY → NeedsProof because
        // placeholder needle "example" wins over live (eval secret-tp-aws).
        let (c, r, _) =
            classify_dotenv_secret_exposure("AWS_ACCESS_KEY_ID=AKIAIOSCOLONIAFIXTURE12\n");
        assert_eq!(c, Confidence::Confirmed);
        assert!(r.is_none());
        let (c, r, caps) = classify_dotenv_secret_exposure(
            "AWS_ACCESS_KEY_ID=AKIAIOSCOLONIAFIXTURE12\n\
             AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/COLONIAFIXTURE/bPxRfiCYEXAMPLEKEY\n",
        );
        assert_eq!(c, Confidence::NeedsProof);
        assert_eq!(r, Some(DotenvAmbiguityReason::PlaceholderValue));
        assert_eq!(caps.len(), 2);
    }

    #[test]
    fn needs_proof_extra_triage_context_round_trips_without_rename() {
        // Same shape `check_known_paths` writes into evidence.extra for
        // NeedsProof — Prover must deserialize `triage_context` as
        // TriageContext with zero field renaming (Prompt B3.1 / B0.1).
        let captured = [CapturedAssignment {
            key: "API_KEY".into(),
            value: "your-key-here".into(),
        }];
        let triage = dotenv_triage_context(
            "/env-placeholder",
            "API_KEY=your-key-here\n",
            &captured,
            DotenvAmbiguityReason::PlaceholderValue,
            None,
            200,
        );
        let base = json!({
            "path": "/env-placeholder",
            "service_name": "dotenv-ambiguous-placeholder",
            "http_status": 200,
        });
        let extra = merge_needs_proof_extra(base, &triage);

        let serialized = serde_json::to_string_pretty(&extra).expect("serialize");
        assert!(
            serialized.contains("\"triage_context\""),
            "extra must nest triage_context:\n{serialized}"
        );
        assert!(serialized.contains("\"untrusted_snippet\""));
        assert!(serialized.contains("\"technical_signal\""));
        assert!(serialized.contains("\"vuln_class\": \"ExposedSecretFile\""));
        assert!(serialized.contains("\"ambiguity\": \"placeholder_value\""));

        let round_trip: TriageContext = serde_json::from_value(
            extra
                .get("triage_context")
                .cloned()
                .expect("triage_context key"),
        )
        .expect("triage_context must deserialize as TriageContext with no reshape");
        assert_eq!(round_trip.vuln_class, VulnClass::ExposedSecretFile);
        assert!(round_trip.untrusted_snippet.contains("your-key-here"));
        assert_eq!(
            round_trip.technical_signal.get("ambiguity"),
            Some(&json!("placeholder_value"))
        );
        assert_eq!(round_trip.hint, triage.hint);
    }
}
