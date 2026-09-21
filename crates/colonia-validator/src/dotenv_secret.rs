//! Classification helpers for dotenv-shaped `ExposedSecretFile` hits (Val B).
//!
//! The known-path layer still only confirms that an exposure *exists*
//! (status and body markers). For secret *values*, it does **not** decide
//! "real vs fake" fully — that is triage's job. It only routes:
//!
//! - obvious placeholders → [`Confidence::NeedsProof`]
//! - provider-shaped strings (e.g. `sk_test_…`) → [`NeedsProof`] ("needs a
//!   closer look")
//! - otherwise → [`Confidence::Confirmed`] (Val A's unambiguous dummy `.env`)

use colonia_common::finding::VulnClass;
use colonia_common::triage_contract::TriageContext;
use colonia_common::validator_contract::Confidence;
use serde_json::{Value, json};

/// Case-insensitive substrings that mark an assignment value as an obvious
/// documentation / template placeholder — not a recoverable live secret.
///
/// Curated short list (deliberately NOT a full "is this a secret?" oracle):
/// - `your-` / `your_` — `your-key-here`, `your_api_key`
/// - `changeme` / `change_me` — `CHANGE_ME_IN_PROD`, `changeme`
/// - `xxx` — classic mask filler
/// - `example` / `sample` — docs samples
/// - `placeholder` / `insert_` / `replace_me` / `todo`
///
/// Intentionally **omitted**: `dummy`, `not-real` — Val A's unambiguous
/// fixture uses `dummy-not-real-12345` and must stay `Confirmed`.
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

/// Prefixes that look like provider credentials. Matching one means "ambiguous
/// enough for triage," not "confirmed live secret."
pub const DOTENV_PROVIDER_SHAPED_PREFIXES: &[&str] = &[
    "sk_test_",
    "sk_live_",
    "rk_live_",
    "pk_live_",
    "pk_test_",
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

/// Assignment keys whose values we inspect for placeholder / provider shape.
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

/// `true` when `value` matches a curated placeholder needle.
pub fn value_looks_like_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    DOTENV_PLACEHOLDER_NEEDLES
        .iter()
        .any(|needle| lower.contains(needle))
}

/// `true` when `value` starts with a curated provider-shaped prefix.
pub fn value_looks_provider_shaped(value: &str) -> bool {
    DOTENV_PROVIDER_SHAPED_PREFIXES.iter().any(|prefix| {
        value.len() >= prefix.len() && value[..prefix.len()].eq_ignore_ascii_case(prefix)
    })
}

/// Why an `ExposedSecretFile` dotenv hit was routed to NeedsProof (if so).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DotenvAmbiguityReason {
    PlaceholderValue,
    ProviderShapedValue,
}

/// Classify confidence for an `ExposedSecretFile` body after fingerprints matched.
///
/// Does **not** auto-dismiss placeholders — it escalates them to triage.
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
    if captured
        .iter()
        .any(|a| value_looks_provider_shaped(&a.value))
    {
        return (
            Confidence::NeedsProof,
            Some(DotenvAmbiguityReason::ProviderShapedValue),
            captured,
        );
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
        DotenvAmbiguityReason::ProviderShapedValue => "provider_shaped_value",
    };
    let hint = match reason {
        DotenvAmbiguityReason::PlaceholderValue => {
            "Captured assignment looks like a documentation placeholder; triage should reject unless a live credential is also present"
        }
        DotenvAmbiguityReason::ProviderShapedValue => {
            "Captured assignment is provider-shaped; triage must decide confirm vs reject — validator does not auto-confirm"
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

    #[test]
    fn placeholder_needles_match_fixture_values() {
        assert!(value_looks_like_placeholder("your-key-here"));
        assert!(value_looks_like_placeholder("CHANGE_ME_IN_PROD"));
        assert!(value_looks_like_placeholder("xxx"));
        assert!(!value_looks_like_placeholder("dummy-not-real-12345"));
    }

    #[test]
    fn provider_shaped_matches_stripe_test_prefix() {
        assert!(value_looks_provider_shaped(
            "sk_test_51COLONIAFIXTUREm9Kx7Wp2Qn4Rv8Ty6Hb3Jc5Lf1Gd0Sa9UeZq4Ni8"
        ));
        assert!(!value_looks_provider_shaped("dummy-not-real-12345"));
    }

    #[test]
    fn classify_val_a_dummy_confirmed_placeholder_and_stripe_need_proof() {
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
        assert_eq!(r, Some(DotenvAmbiguityReason::ProviderShapedValue));
    }
}
