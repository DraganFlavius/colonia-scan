//! Binary-level tests for O-04: `colonia run` must name the issuer it trusts
//! with `--issuer-pubkey`, and must refuse a scope token signed by any other
//! key before it scans anything.
//!
//! These run the real `colonia` binary against keys and tokens the real
//! `colonia keygen` / `colonia issue-scope` commands produced. They need no
//! Docker and no fixture stack. The one test that lets a run proceed uses
//! `--skip-crtsh` and no seed host, so it makes no request to a scan target.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn colonia(args: &[&str], dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_colonia"))
        .args(args)
        .current_dir(dir)
        // A stray key in the developer's environment must not turn on triage
        // or change what these runs do.
        .env_remove("OPENAI_API_KEY")
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn colonia {args:?}: {e}"))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("colonia-issuer-{label}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `sha256:` + SHA-256 of the 32 public-key bytes in `issuer.pub`, computed
/// here with the `sha2` crate directly, not with the code under test.
fn fingerprint_of(pub_file: &Path) -> String {
    let bytes = hex::decode(std::fs::read_to_string(pub_file).unwrap().trim()).unwrap();
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

struct World {
    dir: PathBuf,
}

impl World {
    /// Two independent issuers, A and B, and a scope token signed by A.
    fn new(label: &str) -> Self {
        let dir = temp_dir(label);
        for who in ["a", "b"] {
            let out = colonia(&["keygen", "--out", &format!("keys-{who}")], &dir);
            assert!(out.status.success(), "keygen {who}: {}", text(&out.stderr));
        }
        let out = colonia(
            &[
                "issue-scope",
                "--domain",
                "colonia.test",
                "--days",
                "1",
                "--key",
                "keys-a/issuer.key",
                "--out",
                "scope-a.json",
            ],
            &dir,
        );
        assert!(out.status.success(), "issue-scope: {}", text(&out.stderr));
        Self { dir }
    }

    fn pub_of(&self, who: &str) -> PathBuf {
        self.dir.join(format!("keys-{who}/issuer.pub"))
    }

    fn out_dir(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn run(&self, out: &str, extra: &[&str]) -> Output {
        let mut args = vec![
            "run",
            "--domain",
            "colonia.test",
            "--scope-token",
            "scope-a.json",
            "--skip-crtsh",
            "--out",
            out,
        ];
        args.extend_from_slice(extra);
        colonia(&args, &self.dir)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

#[test]
fn run_without_issuer_pubkey_is_refused_before_anything_happens() {
    let w = World::new("none");
    let out = w.run("out", &[]);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("--issuer-pubkey"), "stderr: {stderr}");
    assert!(stderr.contains("nothing was scanned"), "stderr: {stderr}");
    assert!(
        !w.out_dir("out").exists(),
        "a refused run must not even create its output directory"
    );
}

#[test]
fn run_with_the_wrong_issuer_pinned_refuses_a_valid_token() {
    let w = World::new("wrong");
    // The token is perfectly valid, signed by A. Only B is trusted.
    let b = w.pub_of("b");
    let out = w.run("out", &["--issuer-pubkey", b.to_str().unwrap()]);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("nothing was scanned"), "stderr: {stderr}");
    // The operator is told who signed it and who was pinned.
    assert!(stderr.contains(&fingerprint_of(&w.pub_of("a"))), "{stderr}");
    assert!(stderr.contains(&fingerprint_of(&b)), "{stderr}");
    assert!(!w.out_dir("out").exists());
}

#[test]
fn run_with_a_pinned_issuer_proceeds_and_records_who_authorized_it() {
    let w = World::new("right");
    let a = w.pub_of("a");
    let out = w.run("out", &["--issuer-pubkey", a.to_str().unwrap()]);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    let expected = fingerprint_of(&a);
    assert!(
        stderr.contains(&expected),
        "banner must name the issuer: {stderr}"
    );

    let summary: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(w.out_dir("out").join("run-summary.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(summary["scope_issuer_fingerprint"], expected);
}

#[test]
fn run_accepts_the_issuer_among_several_pinned_keys() {
    let w = World::new("rotation");
    let (a, b) = (w.pub_of("a"), w.pub_of("b"));
    // B first, A second: the match must not depend on position.
    let out = w.run(
        "out",
        &[
            "--issuer-pubkey",
            b.to_str().unwrap(),
            "--issuer-pubkey",
            a.to_str().unwrap(),
        ],
    );
    assert!(out.status.success(), "stderr: {}", text(&out.stderr));
    assert!(text(&out.stderr).contains("one of 2 pinned issuer key(s)"));
}

#[test]
fn run_refuses_an_unusable_pubkey_file_and_names_it() {
    let w = World::new("badpub");
    std::fs::write(w.dir.join("garbage.pub"), "this is not a key").unwrap();
    let out = w.run("out", &["--issuer-pubkey", "garbage.pub"]);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("garbage.pub"), "stderr: {stderr}");
    assert!(stderr.contains("nothing was scanned"), "stderr: {stderr}");
    assert!(!w.out_dir("out").exists());

    let out = w.run("out", &["--issuer-pubkey", "does-not-exist.pub"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("does-not-exist.pub"));
}

#[test]
fn one_bad_pubkey_among_good_ones_fails_the_run() {
    let w = World::new("onebad");
    std::fs::write(w.dir.join("garbage.pub"), "zz").unwrap();
    let a = w.pub_of("a");
    let out = w.run(
        "out",
        &[
            "--issuer-pubkey",
            a.to_str().unwrap(),
            "--issuer-pubkey",
            "garbage.pub",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        !w.out_dir("out").exists(),
        "no partial trust set may be used"
    );
}

#[test]
fn a_tampered_token_from_the_pinned_issuer_is_an_invalid_signature_not_an_untrusted_issuer() {
    let w = World::new("tamper");
    let path = w.dir.join("scope-a.json");
    let mut token: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    token["domains"]
        .as_array_mut()
        .unwrap()
        .push("victim.example".into());
    std::fs::write(&path, serde_json::to_string(&token).unwrap()).unwrap();

    let a = w.pub_of("a");
    let out = w.run("out", &["--issuer-pubkey", a.to_str().unwrap()]);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("signature is invalid"), "stderr: {stderr}");
    assert!(!stderr.contains("not among the pinned"), "stderr: {stderr}");
}

#[test]
fn run_help_documents_the_flag() {
    let dir = temp_dir("help");
    let out = colonia(&["run", "--help"], &dir);
    let help = text(&out.stdout);
    assert!(help.contains("--issuer-pubkey"), "help: {help}");
    assert!(help.contains("out-of-band"), "help: {help}");
    std::fs::remove_dir_all(dir).ok();
}
