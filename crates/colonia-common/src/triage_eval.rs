//! Labeled-set evaluation for [`crate::triage_contract::TriageEngine`].
//!
//! This is an **ML eval harness**, not a unit test of the OpenAI client.
//! Wiremock / FakeTriageEngine tests prove plumbing; this module scores a
//! model against a human-labeled set (precision / recall / F1).
//!
//! # CI gating (cost)
//! The live runner lives in `tests/triage_eval_live.rs`, marked `#[ignore]`
//! **and** requiring `COLONIA_TRIAGE_EVAL=1`. Default `cargo test` skips it.
//! The fixture CI job uses `--include-ignored` but does **not** set
//! `COLONIA_TRIAGE_EVAL`, so the live test early-returns without spending
//! API budget. Invoke explicitly:
//! ```text
//! COLONIA_TRIAGE_EVAL=1 cargo test -p colonia-common --test triage_eval_live -- --ignored --nocapture
//! ```
//! (`OPENAI_API_KEY` must be set.)

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::finding::VulnClass;
use crate::triage_contract::{TriageContext, TriageEngine, TriageError};

/// One human-labeled triage case.
///
/// `note` is for reviewers: why this label is correct, and where humans
/// might disagree (especially borderline rows).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriageExample {
    /// Stable id for tables / diffs (`xss-tp-html-body`, …).
    pub id: String,
    pub context: TriageContext,
    /// Human label: `true` = confirmed vulnerability (Prover may proceed).
    pub expected: bool,
    /// Why this example is labeled this way (disagreement risk goes here).
    pub note: String,
    /// When `true`, this row exercises a capability the **current** Val B
    /// production wiring will not send (e.g. HTML attribute-context XSS,
    /// which Val A deliberately left out of scope). Still run through the
    /// engine for visibility, but **excluded** from the in-wave
    /// precision / recall / F1 numbers so F1 is not credited for coverage
    /// nothing in production exercises yet.
    #[serde(default)]
    pub future_capability: bool,
}

/// Seeded labeled set shipped with the crate (`eval/triage_examples.json`).
pub const SEEDED_TRIAGE_EXAMPLES_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/eval/triage_examples.json"
));

/// Env var that enables the live LLM eval (in addition to `--ignored`).
pub const ENV_COLONIA_TRIAGE_EVAL: &str = "COLONIA_TRIAGE_EVAL";

/// Parse the seeded JSON fixture (or any same-shaped document).
pub fn load_triage_examples(json: &str) -> Result<Vec<TriageExample>, String> {
    serde_json::from_str(json).map_err(|e| format!("triage examples JSON: {e}"))
}

/// Load [`SEEDED_TRIAGE_EXAMPLES_JSON`].
pub fn seeded_triage_examples() -> Result<Vec<TriageExample>, String> {
    load_triage_examples(SEEDED_TRIAGE_EXAMPLES_JSON)
}

/// Binary classification counts for one slice of the labeled set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConfusionCounts {
    pub tp: u32,
    pub fp: u32,
    pub tn: u32,
    pub fn_: u32,
}

impl ConfusionCounts {
    pub fn observe(self, expected: bool, predicted: bool) -> Self {
        match (expected, predicted) {
            (true, true) => Self {
                tp: self.tp + 1,
                ..self
            },
            (false, true) => Self {
                fp: self.fp + 1,
                ..self
            },
            (false, false) => Self {
                tn: self.tn + 1,
                ..self
            },
            (true, false) => Self {
                fn_: self.fn_ + 1,
                ..self
            },
        }
    }

    pub fn precision(self) -> f64 {
        let den = self.tp + self.fp;
        if den == 0 {
            0.0
        } else {
            f64::from(self.tp) / f64::from(den)
        }
    }

    pub fn recall(self) -> f64 {
        let den = self.tp + self.fn_;
        if den == 0 {
            0.0
        } else {
            f64::from(self.tp) / f64::from(den)
        }
    }

    pub fn f1(self) -> f64 {
        let p = self.precision();
        let r = self.recall();
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }

    pub fn support(self) -> u32 {
        self.tp + self.fp + self.tn + self.fn_
    }
}

/// One row in the per-example report table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalRow {
    pub id: String,
    pub vuln_class: VulnClass,
    pub expected: bool,
    pub predicted: bool,
    pub match_ok: bool,
    pub future_capability: bool,
    pub model: String,
    pub reasoning: String,
}

/// Full harness result: rows + aggregate / per-class metrics.
///
/// `overall` / `per_class` count only **in-wave** examples
/// (`future_capability == false`). `future_held_out` scores the held-out
/// rows separately so they remain visible without inflating wave F1.
#[derive(Debug, Clone, PartialEq)]
pub struct EvalReport {
    pub rows: Vec<EvalRow>,
    pub overall: ConfusionCounts,
    pub per_class: BTreeMap<&'static str, ConfusionCounts>,
    pub future_held_out: ConfusionCounts,
}

impl EvalReport {
    /// Human-readable metrics table (precision / recall / F1 + row detail).
    pub fn render_table(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{:<28} {:>5} {:>5} {:>5} {:>5} {:>8} {:>8} {:>8} {:>5}",
            "slice", "tp", "fp", "tn", "fn", "prec", "recall", "f1", "n"
        );
        let _ = writeln!(out, "{}", "-".repeat(90));
        self.write_metric_line(&mut out, "OVERALL (in-wave)", self.overall);
        for (name, counts) in &self.per_class {
            self.write_metric_line(&mut out, name, *counts);
        }
        if self.future_held_out.support() > 0 {
            self.write_metric_line(&mut out, "FUTURE (held out)", self.future_held_out);
        }
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{:<28} {:<18} {:>4} {:>4} {:>5}  reasoning (trunc)",
            "id", "class", "exp", "pred", "ok?"
        );
        let _ = writeln!(out, "{}", "-".repeat(90));
        for row in &self.rows {
            let reasoning: String = row.reasoning.chars().take(56).collect();
            let _ = writeln!(
                out,
                "{:<28} {:<18} {:>4} {:>4} {:>5}  {}",
                truncate_id(&row.id, 28),
                row.vuln_class.name(),
                row.expected as u8,
                row.predicted as u8,
                if row.match_ok { "yes" } else { "NO" },
                reasoning
            );
        }
        out
    }

    fn write_metric_line(&self, out: &mut String, name: &str, c: ConfusionCounts) {
        let _ = writeln!(
            out,
            "{:<28} {:>5} {:>5} {:>5} {:>5} {:>8.3} {:>8.3} {:>8.3} {:>5}",
            name,
            c.tp,
            c.fp,
            c.tn,
            c.fn_,
            c.precision(),
            c.recall(),
            c.f1(),
            c.support()
        );
    }
}

fn truncate_id(id: &str, max: usize) -> String {
    if id.chars().count() <= max {
        id.to_string()
    } else {
        let t: String = id.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
    }
}

/// Run every example through `engine` and score against labels.
///
/// Per-class buckets use each example's `context.vuln_class.name()` — not a
/// hardcoded XSS/secret list — so a third labeled class in the JSON fixture
/// gets its own precision/recall/F1 with no harness code change.
/// Examples with `future_capability: true` still produce rows but are
/// excluded from `overall` / `per_class` and counted only in
/// `future_held_out`.
pub async fn run_triage_eval(
    engine: &dyn TriageEngine,
    examples: &[TriageExample],
) -> Result<EvalReport, TriageError> {
    let mut rows = Vec::with_capacity(examples.len());
    let mut overall = ConfusionCounts::default();
    let mut per_class: BTreeMap<&'static str, ConfusionCounts> = BTreeMap::new();
    let mut future_held_out = ConfusionCounts::default();

    for ex in examples {
        let verdict = engine.triage(&ex.context).await?;
        let predicted = verdict.confirmed;
        let match_ok = predicted == ex.expected;
        if ex.future_capability {
            future_held_out = future_held_out.observe(ex.expected, predicted);
        } else {
            overall = overall.observe(ex.expected, predicted);
            let class_name = ex.context.vuln_class.name();
            let class_counts = per_class.remove(class_name).unwrap_or_default();
            per_class.insert(class_name, class_counts.observe(ex.expected, predicted));
        }
        rows.push(EvalRow {
            id: ex.id.clone(),
            vuln_class: ex.context.vuln_class,
            expected: ex.expected,
            predicted,
            match_ok,
            future_capability: ex.future_capability,
            model: verdict.model,
            reasoning: verdict.reasoning,
        });
    }

    Ok(EvalReport {
        rows,
        overall,
        per_class,
        future_held_out,
    })
}

/// `true` when the operator explicitly opted into a live (paid) eval run.
pub fn triage_eval_enabled() -> bool {
    matches!(
        std::env::var(ENV_COLONIA_TRIAGE_EVAL).as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(feature = "test-support")]
    use crate::triage_contract::FakeTriageEngine;

    #[test]
    fn seeded_fixture_has_at_least_six_per_val_b_class() {
        let examples = seeded_triage_examples().expect("seeded JSON");
        let mut xss = 0u32;
        let mut secret = 0u32;
        let mut xss_borderline = 0u32;
        let mut secret_borderline = 0u32;
        for ex in &examples {
            match ex.context.vuln_class {
                VulnClass::ReflectedXss => {
                    xss += 1;
                    if ex.note.to_lowercase().contains("borderline") {
                        xss_borderline += 1;
                    }
                }
                VulnClass::ExposedSecretFile => {
                    secret += 1;
                    if ex.note.to_lowercase().contains("borderline") {
                        secret_borderline += 1;
                    }
                }
                other => panic!("unexpected class in seed set: {}", other.name()),
            }
        }
        assert!(xss >= 6, "need ≥6 XSS examples, got {xss}");
        assert!(secret >= 6, "need ≥6 secret examples, got {secret}");
        assert!(
            xss_borderline >= 1,
            "need ≥1 borderline XSS example documented in note"
        );
        assert!(
            secret_borderline >= 1,
            "need ≥1 borderline secret example documented in note"
        );
        assert!(
            examples.iter().any(|e| e.expected) && examples.iter().any(|e| !e.expected),
            "seed set must include both positive and negative labels"
        );
        assert!(
            examples.iter().any(|e| e.future_capability),
            "seed set should mark held-out future-capability rows explicitly"
        );
        assert!(
            examples
                .iter()
                .any(|e| e.id == "xss-tp-html-attribute" && e.future_capability),
            "xss-tp-html-attribute must be held out as future_capability"
        );
    }

    #[test]
    fn confusion_metrics_known_matrix() {
        // 2 TP, 1 FP, 3 TN, 1 FN
        let mut c = ConfusionCounts::default();
        c = c.observe(true, true);
        c = c.observe(true, true);
        c = c.observe(false, true);
        c = c.observe(false, false);
        c = c.observe(false, false);
        c = c.observe(false, false);
        c = c.observe(true, false);
        assert_eq!(c.tp, 2);
        assert_eq!(c.fp, 1);
        assert_eq!(c.tn, 3);
        assert_eq!(c.fn_, 1);
        assert!((c.precision() - 2.0 / 3.0).abs() < 1e-9);
        assert!((c.recall() - 2.0 / 3.0).abs() < 1e-9);
        assert!((c.f1() - 2.0 / 3.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn harness_scores_perfect_fake_engine_on_seed() {
        let examples = seeded_triage_examples().expect("seed");
        // Engine that cheats using the label — proves scoring, not the LLM.
        struct Oracle;
        #[async_trait::async_trait]
        impl TriageEngine for Oracle {
            async fn triage(
                &self,
                ctx: &TriageContext,
            ) -> Result<crate::triage_contract::TriageVerdict, TriageError> {
                let examples = seeded_triage_examples().expect("seed");
                let ex = examples
                    .iter()
                    .find(|e| e.context == *ctx)
                    .expect("context must be from seed");
                Ok(crate::triage_contract::TriageVerdict {
                    confirmed: ex.expected,
                    reasoning: format!("oracle: {}", ex.id),
                    model: "oracle".into(),
                })
            }
        }
        let report = run_triage_eval(&Oracle, &examples).await.expect("oracle");
        assert_eq!(report.overall.fp, 0);
        assert_eq!(report.overall.fn_, 0);
        assert!((report.overall.f1() - 1.0).abs() < 1e-9);
        assert_eq!(report.future_held_out.support(), 1);
        let table = report.render_table();
        assert!(table.contains("OVERALL (in-wave)"));
        assert!(table.contains("FUTURE (held out)"));
        assert!(table.contains("precision") || table.contains("prec"));
        assert!(table.contains("ReflectedXss") || table.contains("xss-"));
    }

    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn harness_groups_by_context_vuln_class_not_hardcoded_names() {
        // A third class must get its own metrics bucket with no harness edit.
        let examples = vec![TriageExample {
            id: "third-class".into(),
            context: TriageContext {
                vuln_class: VulnClass::ServerSideTemplateInjection,
                untrusted_snippet: "x".into(),
                technical_signal: json!({}),
                hint: None,
            },
            expected: false,
            note: "unit".into(),
            future_capability: false,
        }];
        let engine = FakeTriageEngine::always_reject();
        let report = run_triage_eval(&engine, &examples).await.expect("fake");
        assert!(
            report.per_class.contains_key("ServerSideTemplateInjection"),
            "per_class keys come from VulnClass::name(), got {:?}",
            report.per_class.keys().collect::<Vec<_>>()
        );
    }

    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn fake_engine_mismatch_shows_in_counts() {
        let examples = vec![TriageExample {
            id: "unit-reject".into(),
            context: TriageContext {
                vuln_class: VulnClass::ReflectedXss,
                untrusted_snippet: "x".into(),
                technical_signal: json!({}),
                hint: None,
            },
            expected: true,
            note: "unit".into(),
            future_capability: false,
        }];
        let engine = FakeTriageEngine::always_reject();
        let report = run_triage_eval(&engine, &examples).await.expect("fake");
        assert_eq!(report.overall.fn_, 1);
        assert_eq!(report.overall.tp, 0);
        assert!(!report.rows[0].match_ok);
    }
}
