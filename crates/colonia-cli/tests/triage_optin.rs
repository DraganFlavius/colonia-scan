//! `--triage` is the operator's consent to send ambiguous findings to OpenAI
//! (threat model T-22, O-07). These tests run the real `colonia` binary.
//!
//! None of them reaches the network: the runs use `--skip-crtsh` and no seed
//! host, so there is nothing to scan and nothing ambiguous to triage. What is
//! pinned is the consent and the record, not the model.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use uuid::Uuid;

fn colonia() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_colonia"));
    // A developer's own key must not leak into, or change, these runs.
    cmd.env_remove("OPENAI_API_KEY");
    cmd
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("colonia-triage-optin-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A real scope token for `colonia.test`, made with the binary itself.
fn scope_token(dir: &Path) -> PathBuf {
    let keys = dir.join("keys");
    assert!(
        colonia()
            .args(["keygen", "--out"])
            .arg(&keys)
            .output()
            .unwrap()
            .status
            .success()
    );
    let token = dir.join("scope.json");
    assert!(
        colonia()
            .args([
                "issue-scope",
                "--domain",
                "colonia.test",
                "--days",
                "1",
                "--key"
            ])
            .arg(keys.join("issuer.key"))
            .arg("--out")
            .arg(&token)
            .output()
            .unwrap()
            .status
            .success()
    );
    token
}

fn run(dir: &Path, token: &Path, out: &Path) -> Command {
    let mut cmd = colonia();
    cmd.args([
        "run",
        "--domain",
        "colonia.test",
        "--skip-crtsh",
        "--scope-token",
    ])
    .arg(token)
    // The issuer `scope_token` just created: the run must name who it trusts.
    .arg("--issuer-pubkey")
    .arg(dir.join("keys").join("issuer.pub"))
    .arg("--out")
    .arg(out)
    .current_dir(dir);
    cmd
}

#[test]
fn triage_without_a_key_is_an_error_and_nothing_is_scanned() {
    let dir = temp_dir("nokey");
    let out = dir.join("out");
    // The token path does not even exist: the triage check must come first.
    let result = colonia()
        .args([
            "run",
            "--domain",
            "colonia.test",
            "--triage",
            "--scope-token",
        ])
        .arg(dir.join("missing.json"))
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert!(!result.status.success());
    let err = stderr(&result);
    assert!(err.contains("--triage needs OPENAI_API_KEY"), "{err}");
    assert!(err.contains("nothing was scanned"), "{err}");
    assert!(!out.exists(), "no output directory may be created");
}

#[test]
fn an_empty_key_does_not_count_as_a_key() {
    let dir = temp_dir("emptykey");
    let result = colonia()
        .env("OPENAI_API_KEY", "   ")
        .args([
            "run",
            "--domain",
            "colonia.test",
            "--triage",
            "--scope-token",
        ])
        .arg(dir.join("missing.json"))
        .arg("--out")
        .arg(dir.join("out"))
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(stderr(&result).contains("--triage needs OPENAI_API_KEY"));
}

#[test]
fn a_key_in_the_environment_is_not_consent() {
    let dir = temp_dir("keynoflag");
    let token = scope_token(&dir);
    let out = dir.join("out");
    let result = run(&dir, &token, &out)
        .env("OPENAI_API_KEY", "sk-test-not-a-real-key-0000000000")
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", stderr(&result));
    let err = stderr(&result);
    assert!(err.contains("--triage was not passed"), "{err}");
    assert!(err.contains("nothing is sent to OpenAI"), "{err}");
    assert!(!err.contains("TRIAGE ENABLED"), "{err}");
    assert!(
        !out.join("triage-egress.json").exists(),
        "no triage, no egress record"
    );
}

#[test]
fn with_the_flag_the_operator_is_told_what_leaves_and_gets_a_record() {
    let dir = temp_dir("flag");
    let token = scope_token(&dir);
    let out = dir.join("out");
    let result = run(&dir, &token, &out)
        .env("OPENAI_API_KEY", "sk-test-not-a-real-key-0000000000")
        .arg("--triage")
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", stderr(&result));
    let err = stderr(&result);
    assert!(err.contains("TRIAGE ENABLED"), "{err}");
    assert!(err.contains("api.openai.com"), "{err}");
    assert!(err.contains("Secret values are replaced"), "{err}");
    assert!(err.contains("Not detected"), "{err}");
    assert!(err.contains("triage-egress.json"), "{err}");

    // Nothing ambiguous to triage in this run: the record says so explicitly.
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("triage-egress.json")).unwrap()).unwrap();
    assert_eq!(record["schema_version"], 1);
    assert_eq!(record["provider"], "openai");
    assert_eq!(record["messages_sent"], 0);
    assert_eq!(record["records"].as_array().unwrap().len(), 0);
    assert!(err.contains("0 message(s) sent to OpenAI"), "{err}");
}

#[test]
fn run_help_states_that_triage_is_opt_in_and_what_is_sent() {
    let result = colonia().args(["run", "--help"]).output().unwrap();
    let help = String::from_utf8_lossy(&result.stdout).into_owned();
    assert!(help.contains("--triage"), "{help}");
    assert!(help.contains("Off by default"), "{help}");
    assert!(help.contains("triage-egress.json"), "{help}");
}
