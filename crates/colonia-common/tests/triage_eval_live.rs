//! Live LLM labeled-set eval for Val B triage.
//!
//! # Gating (do not run on every commit)
//! 1. Marked `#[ignore]` — skipped by default `cargo test` and by the plain
//!    CI `cargo test` job.
//! 2. Requires `COLONIA_TRIAGE_EVAL=1` at runtime — the fixture CI job runs
//!    `--include-ignored` but does **not** set this variable, so this test
//!    returns early without calling OpenAI (no accidental API spend).
//! 3. The dedicated `triage-eval` CI job sets `COLONIA_TRIAGE_EVAL=1` and
//!    `OPENAI_API_KEY` from a repo secret, but only when triage-related
//!    paths change (see `.github/workflows/ci.yml`).
//!
//! Run explicitly (costs real tokens):
//! ```text
//! COLONIA_TRIAGE_EVAL=1 cargo test -p colonia-common --test triage_eval_live -- --ignored --nocapture
//! ```
//! Needs `OPENAI_API_KEY` in the environment.

#![allow(clippy::disallowed_methods)] // tests talk to local mock servers and fixtures

use colonia_common::openai_triage::OpenAiTriageEngine;
use colonia_common::triage_eval::{
    ENV_COLONIA_TRIAGE_EVAL, run_triage_eval, seeded_triage_examples, triage_eval_enabled,
};

#[ignore = "live OpenAI labeled-set eval; set COLONIA_TRIAGE_EVAL=1 (costs API calls)"]
#[tokio::test]
async fn live_triage_eval_prints_precision_recall_f1() {
    if !triage_eval_enabled() {
        eprintln!(
            "skipping live triage eval: set {ENV_COLONIA_TRIAGE_EVAL}=1 to run \
             (explicit opt-in; not part of default CI / fixture --include-ignored)"
        );
        return;
    }

    let examples = seeded_triage_examples().expect("seeded labeled set must parse");
    assert!(
        examples.len() >= 12,
        "seed set unexpectedly small: {}",
        examples.len()
    );

    let engine = OpenAiTriageEngine::from_env(reqwest::Client::new())
        .expect("OPENAI_API_KEY must be set when COLONIA_TRIAGE_EVAL=1");

    let report = run_triage_eval(&engine, &examples)
        .await
        .expect("live triage calls must succeed (network / schema / refusal)");

    let table = report.render_table();
    // `--nocapture` surfaces this; also fail the build if somehow empty.
    println!("\n=== Colonia triage labeled-set eval ===\n{table}");
    println!("=== full reasoning (untruncated) ===");
    for row in &report.rows {
        println!(
            "--- {} | expected={} predicted={} ok={} future={} ---\n{}\n",
            row.id, row.expected, row.predicted, row.match_ok, row.future_capability, row.reasoning
        );
    }
    assert!(
        !report.rows.is_empty(),
        "eval produced no rows — labeled set empty?"
    );
    assert_eq!(report.rows.len(), examples.len());
    // Harness success = ran to completion against the live model.
    // F1 is printed for humans; we do not gate merge on a numeric threshold
    // until the seed set and labels have been reviewed in the field.
}
