//! Binary-level tests for O-04 on the replay path: `colonia-verify --replay`
//! makes live requests, so the scope token that authorizes them must come
//! from an issuer the operator pinned with `--issuer-pubkey`.
//!
//! The scope-token check runs before the artifact is read, so these tests
//! pass dummy artifact paths: what matters is which error comes back first.

use colonia_common::scope::{ScopeToken, generate_dev_keypair};
use colonia_common::timestamp::{Duration, Timestamp};
use colonia_common::trust::issuer_fingerprint;
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "colonia-verify-issuer-{label}-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_pub(dir: &Path, name: &str, key: &SigningKey) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, hex::encode(key.verifying_key().to_bytes())).unwrap();
    path
}

fn write_token(dir: &Path, key: &SigningKey) -> PathBuf {
    let token = ScopeToken::sign_new(
        vec!["example.com".to_string()],
        Timestamp::now(),
        Timestamp::now() + Duration::hours(1),
        key,
    );
    let path = dir.join("scope.json");
    std::fs::write(&path, serde_json::to_string(&token).unwrap()).unwrap();
    path
}

fn verify(dir: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_colonia-verify"))
        .args([
            "--artifact",
            "no-such-artifact.json",
            "--signature",
            "no-such.sig",
            "--pubkey",
            "no-such.pub",
        ])
        .args(extra)
        .current_dir(dir)
        .output()
        .expect("spawn colonia-verify")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn replay_without_issuer_pubkey_makes_no_request() {
    let dir = temp_dir("none");
    let signer = generate_dev_keypair();
    let token = write_token(&dir, &signer);
    let out = verify(
        &dir,
        &["--replay", "--scope-token", token.to_str().unwrap()],
    );
    let stdout = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
    assert!(stdout.contains("--issuer-pubkey"), "stdout: {stdout}");
    assert!(
        stdout.contains("refusing to make any live request"),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("artifact"),
        "must fail before the artifact is read: {stdout}"
    );
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn replay_with_an_unpinned_issuer_is_refused_before_the_artifact_is_read() {
    let dir = temp_dir("unpinned");
    let signer = generate_dev_keypair();
    let other = generate_dev_keypair();
    let token = write_token(&dir, &signer);
    let pinned = write_pub(&dir, "other.pub", &other);
    let out = verify(
        &dir,
        &[
            "--replay",
            "--scope-token",
            token.to_str().unwrap(),
            "--issuer-pubkey",
            pinned.to_str().unwrap(),
        ],
    );
    let stdout = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
    assert!(
        stdout.contains("not among the pinned issuer keys"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains(&issuer_fingerprint(&signer.verifying_key().to_bytes())));
    assert!(stdout.contains(&issuer_fingerprint(&other.verifying_key().to_bytes())));
    assert!(
        !stdout.contains("malformed artifact"),
        "artifact must not be read: {stdout}"
    );
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn replay_with_the_pinned_issuer_gets_past_the_gate() {
    let dir = temp_dir("pinned");
    let signer = generate_dev_keypair();
    let token = write_token(&dir, &signer);
    let pinned = write_pub(&dir, "signer.pub", &signer);
    let out = verify(
        &dir,
        &[
            "--replay",
            "--scope-token",
            token.to_str().unwrap(),
            "--issuer-pubkey",
            pinned.to_str().unwrap(),
        ],
    );
    let stdout = stdout(&out);
    // The gate is open, so the next thing to fail is the dummy artifact.
    assert!(stdout.contains("malformed artifact"), "stdout: {stdout}");
    assert!(!stdout.contains("pinned issuer"), "stdout: {stdout}");
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn replay_with_an_unusable_issuer_pubkey_file_is_refused() {
    let dir = temp_dir("badpub");
    let signer = generate_dev_keypair();
    let token = write_token(&dir, &signer);
    std::fs::write(dir.join("bad.pub"), "nope").unwrap();
    let out = verify(
        &dir,
        &[
            "--replay",
            "--scope-token",
            token.to_str().unwrap(),
            "--issuer-pubkey",
            "bad.pub",
        ],
    );
    let stdout = stdout(&out);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
    assert!(
        stdout.contains("--issuer-pubkey rejected"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("bad.pub"), "stdout: {stdout}");
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn issuer_pubkey_without_replay_is_a_usage_error_not_silently_ignored() {
    let dir = temp_dir("norplay");
    let signer = generate_dev_keypair();
    let pinned = write_pub(&dir, "signer.pub", &signer);
    let out = verify(&dir, &["--issuer-pubkey", pinned.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--replay"));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_plain_verification_still_needs_no_scope_token_and_no_issuer_key() {
    // Only --replay touches the network, so only --replay is gated.
    let dir = temp_dir("plain");
    let out = verify(&dir, &[]);
    let stdout = stdout(&out);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout.contains("malformed artifact"), "stdout: {stdout}");
    assert!(!stdout.contains("--issuer-pubkey"), "stdout: {stdout}");
    std::fs::remove_dir_all(dir).ok();
}
