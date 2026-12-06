use super::*;
use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use std::path::PathBuf;

/// A real, non-weak Ed25519 public key derived from a one-byte seed.
fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

/// A 32-byte string that does not decode to a curve point. About half of all
/// byte strings are like this; take the first one found so the test does not
/// hard-code a constant it cannot explain.
fn not_a_point() -> [u8; 32] {
    (0u8..=255)
        .map(|i| {
            let mut bytes = [0u8; 32];
            bytes[0] = i;
            bytes[1] = 0x42;
            bytes
        })
        .find(|bytes| VerifyingKey::from_bytes(bytes).is_err())
        .expect("some byte string must fail to decompress")
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("colonia-trust-{label}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write(dir: &Path, name: &str, contents: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write fixture");
    path
}

fn hex_of(key: &[u8; 32]) -> String {
    hex::encode(key)
}

// -- fingerprint ------------------------------------------------------

#[test]
fn fingerprint_is_sha256_of_the_key_bytes_with_a_prefix() {
    // Independently computed: python3 -c "import hashlib;
    // print(hashlib.sha256(bytes(range(32))).hexdigest())"
    let bytes: [u8; 32] = std::array::from_fn(|i| i as u8);
    assert_eq!(
        issuer_fingerprint(&bytes),
        "sha256:630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"
    );
    assert_eq!(
        issuer_fingerprint(&[0u8; 32]),
        "sha256:66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
    );
}

#[test]
fn different_keys_have_different_fingerprints() {
    assert_ne!(issuer_fingerprint(&key(1)), issuer_fingerprint(&key(2)));
}

// -- building from keys -------------------------------------------------

#[test]
fn an_empty_set_is_refused() {
    assert_eq!(TrustAnchors::from_keys([]), Err(TrustAnchorError::Empty));
    assert_eq!(
        TrustAnchors::from_files::<&str>(&[]),
        Err(TrustAnchorError::Empty)
    );
}

#[test]
fn only_pinned_keys_are_contained() {
    let anchors = TrustAnchors::from_keys([key(1), key(2)]).unwrap();
    assert!(anchors.contains(&key(1)));
    assert!(anchors.contains(&key(2)));
    assert!(!anchors.contains(&key(3)));
    assert!(!anchors.is_empty());
    assert_eq!(anchors.len(), 2);
}

#[test]
fn a_key_that_differs_by_one_bit_is_not_contained() {
    let pinned = key(1);
    let anchors = TrustAnchors::from_keys([pinned]).unwrap();
    for byte in 0..32 {
        for bit in 0..8 {
            let mut other = pinned;
            other[byte] ^= 1 << bit;
            assert!(!anchors.contains(&other), "byte {byte} bit {bit}");
        }
    }
}

#[test]
fn duplicates_collapse_and_order_is_kept() {
    let anchors = TrustAnchors::from_keys([key(2), key(1), key(2), key(1)]).unwrap();
    assert_eq!(anchors.len(), 2);
    assert_eq!(
        anchors.fingerprints(),
        vec![issuer_fingerprint(&key(2)), issuer_fingerprint(&key(1))]
    );
}

#[test]
fn a_byte_string_that_is_not_a_curve_point_is_refused() {
    let bad = not_a_point();
    assert!(matches!(
        TrustAnchors::from_keys([bad]),
        Err(TrustAnchorError::NotAPublicKey { .. })
    ));
    // One bad key spoils the whole set: no silent skip.
    assert!(matches!(
        TrustAnchors::from_keys([key(1), bad]),
        Err(TrustAnchorError::NotAPublicKey { .. })
    ));
}

#[test]
fn small_order_keys_are_refused_as_weak() {
    // y = 1: the identity point. y = p - 1: the point of order 2.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut order_two = [0xffu8; 32];
    order_two[0] = 0xec;
    order_two[31] = 0x7f;
    for weak in [identity, order_two] {
        assert!(
            VerifyingKey::from_bytes(&weak).is_ok(),
            "the fixture must decode, or this test checks the wrong branch"
        );
        assert!(matches!(
            TrustAnchors::from_keys([key(1), weak]),
            Err(TrustAnchorError::WeakKey { .. })
        ));
    }
}

// -- reading files --------------------------------------------------------

#[test]
fn a_keygen_style_file_loads_with_or_without_a_trailing_newline() {
    let dir = temp_dir("ok");
    let k = key(5);
    let plain = write(&dir, "a.pub", hex_of(&k).as_bytes());
    let newline = write(&dir, "b.pub", format!("{}\n", hex_of(&k)).as_bytes());
    let crlf = write(&dir, "c.pub", format!("{}\r\n", hex_of(&k)).as_bytes());
    for path in [plain, newline, crlf] {
        let anchors = TrustAnchors::from_files(&[path]).unwrap();
        assert!(anchors.contains(&k));
    }
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn several_files_make_one_set() {
    let dir = temp_dir("many");
    let a = write(&dir, "a.pub", hex_of(&key(1)).as_bytes());
    let b = write(&dir, "b.pub", hex_of(&key(2)).as_bytes());
    let anchors = TrustAnchors::from_files(&[a, b]).unwrap();
    assert!(anchors.contains(&key(1)) && anchors.contains(&key(2)));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_bad_file_fails_the_whole_set_and_names_that_file() {
    let dir = temp_dir("second-bad");
    let good = write(&dir, "good.pub", hex_of(&key(1)).as_bytes());
    let bad = write(&dir, "bad.pub", b"not hex at all");
    let err = TrustAnchors::from_files(&[good, bad.clone()]).unwrap_err();
    match err {
        TrustAnchorError::NotHex { path, .. } => assert_eq!(path, bad.display().to_string()),
        other => panic!("expected NotHex naming the second file, got {other:?}"),
    }
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn each_way_a_file_can_be_wrong_has_its_own_error() {
    let dir = temp_dir("errors");

    let missing = dir.join("missing.pub");
    assert!(matches!(
        TrustAnchors::from_files(&[missing]),
        Err(TrustAnchorError::Unreadable { .. })
    ));

    assert!(matches!(
        TrustAnchors::from_files(std::slice::from_ref(&dir)),
        Err(TrustAnchorError::Unreadable { reason, .. }) if reason.contains("regular file")
    ));

    let not_hex = write(&dir, "nothex.pub", b"zz".repeat(32).as_slice());
    assert!(matches!(
        TrustAnchors::from_files(&[not_hex]),
        Err(TrustAnchorError::NotHex { .. })
    ));

    for (name, len) in [("empty.pub", 0usize), ("short.pub", 31), ("long.pub", 33)] {
        let path = write(&dir, name, "ab".repeat(len).as_bytes());
        assert_eq!(
            TrustAnchors::from_files(std::slice::from_ref(&path)),
            Err(TrustAnchorError::WrongLength {
                path: path.display().to_string(),
                got: len
            }),
            "{name}"
        );
    }

    let not_point = write(&dir, "nopoint.pub", hex_of(&not_a_point()).as_bytes());
    assert!(matches!(
        TrustAnchors::from_files(&[not_point]),
        Err(TrustAnchorError::NotAPublicKey { .. })
    ));

    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn the_size_cap_is_exact() {
    let dir = temp_dir("cap");
    let k = key(1);
    let mut at_cap = hex_of(&k).into_bytes();
    at_cap.resize(MAX_PUBKEY_FILE_BYTES as usize, b' ');
    let ok = write(&dir, "at-cap.pub", &at_cap);
    assert!(TrustAnchors::from_files(&[ok]).is_ok());

    let mut over = at_cap.clone();
    over.push(b' ');
    let too_big = write(&dir, "over.pub", &over);
    assert_eq!(
        TrustAnchors::from_files(std::slice::from_ref(&too_big)),
        Err(TrustAnchorError::TooLarge {
            path: too_big.display().to_string()
        })
    );
    std::fs::remove_dir_all(dir).ok();
}

#[cfg(unix)]
#[test]
fn a_device_is_not_read() {
    assert!(matches!(
        TrustAnchors::from_files(&["/dev/zero"]),
        Err(TrustAnchorError::Unreadable { reason, .. }) if reason.contains("regular file")
    ));
}

/// Opening a FIFO for reading blocks until a writer appears, so a key path
/// that points at one would hang the process before any scan is refused. The
/// check has to happen before the open.
#[cfg(unix)]
#[test]
fn a_fifo_is_refused_without_blocking() {
    let dir = temp_dir("fifo");
    let fifo = dir.join("pipe.pub");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo must exist on a Unix test machine");
    assert!(made.success());

    let (tx, rx) = std::sync::mpsc::channel();
    let path = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(TrustAnchors::from_files(&[path]));
    });
    let result = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("from_files blocked on a FIFO instead of refusing it");
    assert!(matches!(result, Err(TrustAnchorError::Unreadable { .. })));
    std::fs::remove_dir_all(dir).ok();
}

// -- properties ------------------------------------------------------------

fn model_accepts(key: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(key).is_ok_and(|k| !k.is_weak())
}

proptest! {
    /// For any 32 bytes: the set builds exactly when the bytes are a valid,
    /// non-weak key, and then it contains that key and no other.
    #[test]
    fn building_from_any_key_matches_the_model(k in any::<[u8; 32]>(), other in any::<[u8; 32]>()) {
        match TrustAnchors::from_keys([k]) {
            Ok(anchors) => {
                prop_assert!(model_accepts(&k));
                prop_assert!(anchors.contains(&k));
                prop_assert_eq!(anchors.contains(&other), other == k);
            }
            Err(_) => prop_assert!(!model_accepts(&k)),
        }
    }

    /// Arbitrary file contents never panic, and are accepted only when they
    /// are the hex of one valid, non-weak key (surrounding whitespace aside).
    #[test]
    fn arbitrary_file_contents_never_panic_and_follow_the_model(
        bytes in proptest::collection::vec(any::<u8>(), 0..400)
    ) {
        let dir = temp_dir("prop");
        let path = write(&dir, "k.pub", &bytes);
        let result = TrustAnchors::from_files(&[path]);
        let expected = std::str::from_utf8(&bytes)
            .ok()
            .filter(|_| bytes.len() as u64 <= MAX_PUBKEY_FILE_BYTES)
            .and_then(|text| hex::decode(text.trim()).ok())
            .and_then(|decoded| <[u8; 32]>::try_from(decoded).ok())
            .filter(model_accepts);
        prop_assert_eq!(result.is_ok(), expected.is_some());
        std::fs::remove_dir_all(dir).ok();
    }

    /// A fingerprint is `sha256:` plus 64 lowercase hex digits, for any key.
    #[test]
    fn fingerprints_have_a_fixed_shape(k in any::<[u8; 32]>()) {
        let fp = issuer_fingerprint(&k);
        let digits = fp.strip_prefix("sha256:").expect("prefix");
        prop_assert_eq!(digits.len(), 64);
        prop_assert!(digits.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    }
}
