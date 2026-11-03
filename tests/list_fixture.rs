//! Integration test on a real archive produced by the official client.
//!
//! Fixtures are not versioned (they contain encrypted material and a known
//! password), so the test **skips itself** when the archive is absent rather
//! than failing on a freshly cloned machine.
//! See `tests/README.md` to regenerate it through the oracle.

use std::path::PathBuf;

use oxzed::crypto::EncryptionMode;
use oxzed::meta::AccessKind;

fn fixture() -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test1.zed");
    p.exists().then_some(p)
}

#[test]
fn list_describes_a_zedfree_2025_archive() {
    let Some(path) = fixture() else {
        eprintln!("fixture test1.zed missing, test skipped");
        return;
    };

    let m = oxzed::read_metadata(&path).expect("reading metadata");

    // ZED! FREE only emits AES-128 ("FREE EDITION" banner).
    assert_eq!(m.global.strength_bytes, 16);
    assert_eq!(m.global.mode, Some(EncryptionMode::CbcCts));
    assert_eq!(m.global.files_iv.len(), 16);
    assert_eq!(
        m.extra.created_with.as_deref(),
        Some("{00000014-A810-3CA8-8868-36F59DEFD14D}")
    );

    // A single access entry, by password, administrator.
    assert_eq!(m.access.len(), 1);
    let a = &m.access[0];
    assert_eq!(a.login, "oxidezed");
    assert!(a.is_admin);
    match a.kind {
        AccessKind::Password {
            pbe_iter,
            pba_iter,
            hashfunc_code,
            ..
        } => {
            assert_eq!(pbe_iter, Some(100_000));
            assert_eq!(pba_iter, Some(200_000));
            assert_eq!(hashfunc_code, Some(22), "22 = SHA-256");
        }
        AccessKind::Rsa { .. } => panic!("unexpected RSA access entry"),
    }

    // Sizes are those of the plaintext, checkable against tests/fixtures/test1-plain.
    let mut sizes: Vec<u64> = m.entries.iter().filter_map(|e| e.size).collect();
    sizes.sort_unstable();
    assert_eq!(sizes, vec![17, 30, 4096]);
    assert!(m.entries.iter().all(|e| !e.is_dir));

    // Every entry must point to a stream actually present in the container.
    let mut container = oxzed::cfb::Container::open(&path).expect("opening the container");
    let present: Vec<String> = container
        .stream_names()
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    for e in &m.entries {
        let name = e.stream_name().expect("16-byte file_id");
        assert!(
            present.contains(&name),
            "stream {name} derived from the file_id is missing from the container"
        );
        assert!(
            container.read_stream(&name).expect("reading").is_some(),
            "stream {name} unreadable"
        );
    }

    // The _seals property does not exist in the 2017 specification: we want to
    // be warned the day an archive no longer carries it, or carries others.
    assert!(
        m.property_names.iter().any(|n| n == "_seals"),
        "properties found: {:?}",
        m.property_names
    );
}

#[test]
fn non_cfb_file_rejected_cleanly() {
    let tmp = std::env::temp_dir().join("oxzed-not-an-archive.zed");
    std::fs::write(&tmp, b"this is not an MS-CFB container").expect("writing");
    let err = oxzed::read_metadata(&tmp).expect_err("must fail");
    assert!(
        matches!(err, oxzed::Error::NotCfb(_)),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_file(&tmp);
}
