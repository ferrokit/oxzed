//! Round trip on a real archive: decryption, then re-encryption.
//!
//! The fixture is not versioned; these tests skip themselves when it is absent.

use std::path::PathBuf;

use oxzed::extract;

const PASSWORD: &str = "ChangeMe!";

fn fixture() -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test1.zed");
    p.exists().then_some(p)
}

fn plain_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test1-plain")
}

#[test]
fn extraction_identical_to_original_plaintext() {
    let Some(path) = fixture() else {
        eprintln!("fixture missing, test skipped");
        return;
    };

    let meta = oxzed::read_metadata(&path).expect("metadata");
    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
    let mut container = oxzed::cfb::Container::open(&path).expect("container");

    let mut seen = 0;
    for entry in &meta.entries {
        let name = extract::filename(&meta, &key, entry).expect("decrypted name");
        let got = extract::file_contents(&mut container, &meta, &key, entry).expect("content");

        let expected = std::fs::read(plain_dir().join(&name))
            .unwrap_or_else(|e| panic!("reference plaintext {name:?} unreadable: {e}"));
        assert_eq!(
            got, expected,
            "{name:?} differs from the original plaintext"
        );
        assert_eq!(
            Some(got.len() as u64),
            entry.size,
            "{name:?}: declared size"
        );
        seen += 1;
    }
    assert_eq!(seen, 3, "all three files must be extracted");
}

/// Re-encryption must reproduce **exactly** the bytes of the official client.
/// The comparison is done on the compressed stream, not on the plaintext: two
/// zlib implementations do not produce the same bytes, which would mask an
/// encryption error.
#[test]
fn reencryption_reproduces_official_client_bytes() {
    let Some(path) = fixture() else {
        eprintln!("fixture missing, test skipped");
        return;
    };

    let meta = oxzed::read_metadata(&path).expect("metadata");
    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
    let mut container = oxzed::cfb::Container::open(&path).expect("container");

    for entry in &meta.entries {
        let stream_name = entry.stream_name().expect("stream name");
        let original = container
            .read_stream(&stream_name)
            .expect("reading")
            .expect("stream present");

        let compressed =
            extract::file_compressed(&mut container, &meta, &key, entry).expect("decryption");
        let reencrypted =
            extract::encrypt_stream(&meta, &key, entry, &compressed).expect("re-encryption");

        assert_eq!(
            hex::encode(&reencrypted),
            hex::encode(&original),
            "stream {stream_name} re-encrypted differently from the original"
        );
    }
}

#[test]
fn wrong_password_is_distinct() {
    let Some(path) = fixture() else {
        return;
    };
    let meta = oxzed::read_metadata(&path).expect("metadata");
    let err = extract::unlock(&meta, None, "not the right one").expect_err("must fail");
    assert!(
        matches!(err, oxzed::Error::WrongPassword),
        "unexpected error: {err}"
    );
}

#[test]
fn unknown_login_is_distinct() {
    let Some(path) = fixture() else {
        return;
    };
    let meta = oxzed::read_metadata(&path).expect("metadata");
    let err = extract::unlock(&meta, Some("nobody"), PASSWORD).expect_err("must fail");
    assert!(matches!(err, oxzed::Error::NoSuchUser(_)), "{err}");
}

/// An archive produced by `create` must read back in full.
///
/// The "read back by the official client" part was checked manually in the
/// sandbox; it cannot be automated
/// here, the client being a Linux GUI application.
#[test]
fn created_archive_reads_back_fully() {
    let dir = std::env::temp_dir().join("oxzed-rt");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("created.zed");

    let inputs = vec![
        oxzed::create::Input {
            name: "a.txt".into(),
            data: b"first file\n".to_vec(),
            modified: None,
        },
        oxzed::create::Input {
            name: "b.bin".into(),
            data: (0u8..=255).cycle().take(5000).collect(),
            modified: None,
        },
    ];
    oxzed::create::create(&path, "me", "Password!", &inputs).expect("creation");

    let meta = oxzed::read_metadata(&path).expect("metadata");
    assert_eq!(meta.entries.len(), 2);
    assert_eq!(meta.access.len(), 1);
    assert_eq!(meta.access[0].login, "me");

    let key = extract::unlock(&meta, None, "Password!").expect("unlock");
    let mut container = oxzed::cfb::Container::open(&path).expect("container");

    for input in &inputs {
        let entry = meta
            .entries
            .iter()
            .find(|e| {
                extract::filename(&meta, &key, e).as_deref().ok() == Some(input.name.as_str())
            })
            .unwrap_or_else(|| panic!("entry {:?} missing", input.name));
        let got = extract::file_contents(&mut container, &meta, &key, entry).expect("content");
        assert_eq!(
            got, input.data,
            "{:?} does not read back identically",
            input.name
        );
    }

    // A wrong password must stay distinct on our own archives.
    assert!(matches!(
        extract::unlock(&meta, None, "wrong"),
        Err(oxzed::Error::WrongPassword)
    ));

    let _ = std::fs::remove_file(&path);
}

/// Oracle archive covering the format's edge cases.
///
/// Fixture `test3.zed`: empty file, 1 byte, sizes 15/16/17 (STREAM↔CTS
/// switch), 511/512/513 (chunk boundary), 100 KB incompressible, 100 KB of
/// zeros, a name with spaces, and a directory containing a file.
#[test]
fn oracle_edge_cases_extract_identically() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test3.zed");
    let plain = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test3-plain");
    if !path.exists() || !plain.exists() {
        eprintln!("fixture test3 missing, test skipped");
        return;
    }

    let meta = oxzed::read_metadata(&path).expect("metadata");
    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
    let mut container = oxzed::cfb::Container::open(&path).expect("container");

    let dirs = meta.entries.iter().filter(|e| e.is_dir).count();
    assert_eq!(dirs, 1, "the directory must be recognised as such");

    let mut verified = 0;
    for entry in &meta.entries {
        let name = extract::filename(&meta, &key, entry).expect("decrypted name");
        if entry.is_dir {
            // Directory name as created in the fixture.
            assert_eq!(name, "sous_dossier");
            // A directory has no content, but it must act as a parent.
            assert!(
                meta.entries.iter().any(|e| e.parent_id == entry.file_id),
                "the directory should contain an entry"
            );
            continue;
        }

        let got = extract::file_contents(&mut container, &meta, &key, entry)
            .unwrap_or_else(|e| panic!("{name:?}: {e}"));
        let expected = std::fs::read(plain.join(&name))
            .unwrap_or_else(|e| panic!("witness file {name:?} unreadable: {e}"));
        assert_eq!(got, expected, "{name:?} differs from the witness file");
        assert_eq!(
            Some(got.len() as u64),
            entry.size,
            "{name:?}: declared size"
        );
        verified += 1;
    }
    assert_eq!(
        verified, 13,
        "13 files expected (including one in the directory)"
    );
}

/// Tricky hierarchy produced by the oracle (`test4.zed`).
///
/// Two nested directories bearing the **same** name, two files with the same
/// name in different locations, and an empty directory. This fixture revealed
/// that a "directories first" sort is not enough: a topological sort is needed,
/// otherwise a subdirectory may be processed before its parent.
#[test]
fn oracle_nested_hierarchy() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test4.zed");
    if !path.exists() {
        eprintln!("fixture test4 missing, test skipped");
        return;
    }

    let meta = oxzed::read_metadata(&path).expect("metadata");
    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");

    assert_eq!(meta.entries.iter().filter(|e| e.is_dir).count(), 3);
    assert_eq!(meta.entries.iter().filter(|e| !e.is_dir).count(), 2);

    // Topological order places every parent before its children.
    let order = meta.hierarchy_order().expect("consistent hierarchy");
    assert_eq!(order.len(), meta.entries.len());
    let mut seen: Vec<&[u8]> = Vec::new();
    for e in &order {
        if !e.parent_id.iter().all(|&b| b == 0) {
            assert!(
                seen.iter().any(|id| *id == e.parent_id),
                "a child precedes its parent in the returned order"
            );
        }
        seen.push(&e.file_id);
    }

    // The two files bear the same name but live in different places: one at
    // the root, the other two levels down.
    let files: Vec<&oxzed::meta::Entry> = meta.entries.iter().filter(|e| !e.is_dir).collect();
    let names: Vec<String> = files
        .iter()
        .map(|e| extract::filename(&meta, &key, e).expect("name"))
        .collect();
    assert_eq!(names[0], names[1], "the two files do share a name");
    assert_ne!(
        files[0].parent_id, files[1].parent_id,
        "but in different directories"
    );

    // And an empty directory indeed contains nothing.
    let empty = meta
        .entries
        .iter()
        .filter(|e| e.is_dir)
        .find(|d| !meta.entries.iter().any(|e| e.parent_id == d.file_id))
        .expect("an empty directory is expected");
    // Directory name as created in the fixture.
    assert_eq!(
        extract::filename(&meta, &key, empty).expect("name"),
        "dossier_vide"
    );
}

/// `list --with-names` must return the same names as extraction, and the
/// topological order must stay consistent on a flat archive.
#[test]
fn displayed_and_extracted_names_match() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test3.zed");
    if !path.exists() {
        return;
    }
    let meta = oxzed::read_metadata(&path).expect("metadata");
    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");

    for e in meta.hierarchy_order().expect("hierarchy") {
        let raw = extract::filename(&meta, &key, e).expect("name");
        let safe = extract::safe_filename(&meta, &key, e).expect("safe name");
        assert_eq!(raw, safe, "no name in this fixture should be rejected");
        assert!(!raw.is_empty());
    }
}

/// An archive written under each derivation and key size reads back, and
/// declares the derivation it was written with.
#[test]
fn every_derivation_and_key_size_round_trips() {
    use oxzed::create::{Input, KeySize, Options};
    use oxzed::crypto::Derivation;

    let dir = std::env::temp_dir().join("oxzed-derivations");
    std::fs::create_dir_all(&dir).expect("temp dir");

    for (derivation, code) in [
        (Derivation::Pkcs12Sha256, 22),
        (Derivation::Pbkdf2Sha512, 43),
    ] {
        for key_size in [KeySize::Aes128, KeySize::Aes256] {
            let path = dir.join(format!("d{code}-{}.zed", key_size.bytes()));
            oxzed::create::create_with(
                &path,
                "pass phrase é",
                &[Input {
                    name: "a.txt".into(),
                    data: b"content".to_vec(),
                    modified: None,
                }],
                &Options::new("me").key_size(key_size).derivation(derivation),
            )
            .expect("create");

            let meta = oxzed::read_metadata(&path).expect("metadata");
            let oxzed::meta::AccessKind::Password { hashfunc_code, .. } = &meta.access[0].kind
            else {
                panic!("password access expected");
            };
            assert_eq!(*hashfunc_code, Some(code));

            let key = extract::unlock(&meta, None, "pass phrase é").expect("unlock");
            assert_eq!(key.len(), key_size.bytes());
            let mut container = oxzed::cfb::Container::open(&path).expect("container");
            let got = extract::file_contents(&mut container, &meta, &key, &meta.entries[0])
                .expect("content");
            assert_eq!(got, b"content");
            assert!(matches!(
                extract::unlock(&meta, None, "pass phrase e"),
                Err(oxzed::Error::WrongPassword)
            ));
            std::fs::remove_file(&path).ok();
        }
    }
}
