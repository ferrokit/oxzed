//! Malformed, hostile or absurd archives.
//!
//! A `.zed` archive often arrives by e-mail: its content is an input we do not
//! control. The property sought here is not to succeed in reading these files,
//! but to **never panic** and to return an intelligible error.

use std::io::Write;
use std::path::PathBuf;

use oxzed::create::Input;
use oxzed::{extract, Error};

const PASSWORD: &str = "ChangeMe!";

fn dir() -> PathBuf {
    let d = std::env::temp_dir().join("oxzed-robustness");
    std::fs::create_dir_all(&d).expect("temporary directory");
    d
}

/// Valid reference archive, which the tests then mangle.
fn valid_archive(name: &str) -> PathBuf {
    let path = dir().join(name);
    let inputs = vec![
        Input {
            name: "a.txt".into(),
            data: b"content a".to_vec(),
            modified: None,
        },
        Input {
            name: "b.bin".into(),
            data: (0u8..200).collect(),
            modified: None,
        },
    ];
    oxzed::create::create(&path, "u", PASSWORD, &inputs).expect("creation");
    path
}

#[test]
fn empty_file_rejected() {
    let p = dir().join("empty.zed");
    std::fs::write(&p, b"").expect("writing");
    assert!(oxzed::read_metadata(&p).is_err());
}

#[test]
fn bare_cfb_header_rejected() {
    let p = dir().join("header.zed");
    // Correct MS-CFB signature, then nothing more.
    std::fs::write(&p, hex::decode("d0cf11e0a1b11ae1").unwrap()).expect("writing");
    let err = oxzed::read_metadata(&p).expect_err("must fail");
    assert!(matches!(err, Error::NotCfb(_) | Error::Io(_)), "{err}");
}

#[test]
fn archive_truncated_at_many_lengths() {
    let src = valid_archive("truncate_src.zed");
    let full = std::fs::read(&src).expect("reading");

    // A truncation at any length must fail cleanly.
    let mut tested = 0;
    for cut in (0..full.len()).step_by(997) {
        let p = dir().join("truncated.zed");
        std::fs::write(&p, &full[..cut]).expect("writing");
        // The only contract: no panic. Reading may succeed if the cut falls
        // after the metadata, which is acceptable.
        let _ = oxzed::read_metadata(&p);
        tested += 1;
    }
    assert!(tested > 10, "too few lengths tested");
}

#[test]
fn corrupted_bytes_all_over() {
    let src = valid_archive("corrupt_src.zed");
    let full = std::fs::read(&src).expect("reading");

    for offset in (0..full.len()).step_by(521) {
        let mut mutated = full.clone();
        mutated[offset] ^= 0xFF;
        let p = dir().join("corrupt.zed");
        std::fs::write(&p, &mutated).expect("writing");

        // Reading metadata: may succeed or fail, never panic.
        if let Ok(meta) = oxzed::read_metadata(&p) {
            // If the metadata passes, unlocking and extraction must behave
            // cleanly as well.
            if let Ok(key) = extract::unlock(&meta, None, PASSWORD) {
                if let Ok(mut c) = oxzed::cfb::Container::open(&p) {
                    for e in &meta.entries {
                        let _ = extract::safe_filename(&meta, &key, e);
                        let _ = extract::file_contents(&mut c, &meta, &key, e);
                    }
                }
            }
        }
    }
}

#[test]
fn archive_without_any_file() {
    let p = dir().join("no_file.zed");
    oxzed::create::create(&p, "u", PASSWORD, &[]).expect("creating an empty archive");

    let meta = oxzed::read_metadata(&p).expect("metadata");
    assert_eq!(meta.entries.len(), 0);
    assert_eq!(meta.access.len(), 1);
    // Unlocking must work even without content.
    extract::unlock(&meta, None, PASSWORD).expect("unlock");
}

#[test]
fn dangerous_names_are_rejected() {
    // Build an archive whose names are hostile, then check that
    // `safe_filename` rejects them all.
    let p = dir().join("hostile_names.zed");
    let _ = std::fs::remove_file(&p);
    let hostile = [
        "../escape.txt",
        "../../etc/passwd",
        "sub/path.txt",
        "windows\\path.txt",
        "..",
        ".",
        "C:absolute.txt",
    ];
    let inputs: Vec<Input> = hostile
        .iter()
        .map(|n| Input {
            name: (*n).to_string(),
            data: b"payload".to_vec(),
            modified: None,
        })
        .collect();
    // `create` refuses each of them: oxzed does not store what it would
    // not extract. Another writer can, so the archive is built unchecked.
    for input in &inputs {
        let alone = std::slice::from_ref(input);
        assert!(
            matches!(
                oxzed::create::create(&p, "u", PASSWORD, alone),
                Err(Error::UnusableName { .. })
            ),
            "create should have refused {:?}",
            input.name
        );
    }
    assert!(!p.exists(), "a refused creation writes nothing");
    let opts = oxzed::create::Options::new("u").unchecked_names();
    oxzed::create::create_with(&p, PASSWORD, &inputs, &opts).expect("creation");

    let meta = oxzed::read_metadata(&p).expect("metadata");
    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");

    for entry in &meta.entries {
        let raw = extract::filename(&meta, &key, entry).expect("raw name");
        let verdict = extract::safe_filename(&meta, &key, entry);
        assert!(
            matches!(verdict, Err(Error::UnsafeFilename { .. })),
            "the name {raw:?} should have been rejected"
        );
    }
}

#[test]
fn very_long_filename() {
    // 2000 characters: the encrypted name spans more than 100 AES blocks.
    let name = format!("{}.txt", "x".repeat(2000));
    let p = dir().join("long_name.zed");
    let inputs = vec![Input {
        name: name.clone(),
        data: b"ok".to_vec(),
        modified: None,
    }];
    oxzed::create::create(&p, "u", PASSWORD, &inputs).expect("creation");

    let meta = oxzed::read_metadata(&p).expect("metadata");
    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
    assert_eq!(
        extract::safe_filename(&meta, &key, &meta.entries[0]).expect("name"),
        name
    );
}

#[test]
fn tricky_unicode_names() {
    let tricky = [
        "file\u{200B}invisible.txt",       // zero-width space
        "arabic\u{202E}esrever.txt",       // right-to-left override
        "e\u{0301}combining.txt",          // combining accent
        "\u{1F3F4}\u{E0067}\u{E0062}.bin", // tag sequence
        "no_NUL_but_a\u{FEFF}bom.txt",
    ];
    let p = dir().join("unicode.zed");
    let inputs: Vec<Input> = tricky
        .iter()
        .map(|n| Input {
            name: (*n).to_string(),
            data: n.as_bytes().to_vec(),
            modified: None,
        })
        .collect();
    oxzed::create::create(&p, "u", PASSWORD, &inputs).expect("creation");

    let meta = oxzed::read_metadata(&p).expect("metadata");
    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
    let mut c = oxzed::cfb::Container::open(&p).expect("container");

    for expected in tricky {
        let e = meta
            .entries
            .iter()
            .find(|e| extract::filename(&meta, &key, e).ok().as_deref() == Some(expected))
            .unwrap_or_else(|| panic!("name {expected:?} not found after round trip"));
        let got = extract::file_contents(&mut c, &meta, &key, e).expect("content");
        assert_eq!(got, expected.as_bytes());
    }
}

#[test]
fn wrong_password_does_not_leak_into_extraction() {
    let p = valid_archive("wrong_pw.zed");
    let meta = oxzed::read_metadata(&p).expect("metadata");
    // The PBA verifier must stop dead, before any attempt to decrypt the
    // content.
    for attempt in ["", "ChangeMe", "ChangeMe!!", "changeme!", " ChangeMe!"] {
        assert!(
            matches!(
                extract::unlock(&meta, None, attempt),
                Err(Error::WrongPassword)
            ),
            "{attempt:?} should have been rejected"
        );
    }
}

#[test]
fn truncated_oleps_metadata() {
    // Replace the metadata stream with fragments of itself.
    let src = valid_archive("oleps_src.zed");
    let mut c = oxzed::cfb::Container::open(&src).expect("container");
    let stream = c.metadata_stream().expect("metadata stream");
    drop(c);

    for cut in [
        0,
        1,
        8,
        27,
        47,
        48,
        60,
        100,
        stream.len() / 2,
        stream.len() - 1,
    ] {
        let p = dir().join("oleps_truncated.zed");
        let mut out = cfb::create(&p).expect("CFB creation");
        {
            let mut s = out
                .create_stream(oxzed::cfb::METADATA_STREAM)
                .expect("stream");
            s.write_all(&stream[..cut]).expect("writing");
        }
        out.flush().expect("flush");
        drop(out);

        let r = oxzed::read_metadata(&p);
        assert!(r.is_err(), "metadata cut at {cut} was accepted");
    }
}

#[test]
fn missing_and_empty_login() {
    let p = valid_archive("logins.zed");
    let meta = oxzed::read_metadata(&p).expect("metadata");
    assert!(matches!(
        extract::unlock(&meta, Some(""), PASSWORD),
        Err(Error::NoSuchUser(_))
    ));
    assert!(matches!(
        extract::unlock(&meta, Some("nonexistent"), PASSWORD),
        Err(Error::NoSuchUser(_))
    ));
}

#[test]
fn zero_size_content_and_all_zero_file() {
    let p = dir().join("degenerate.zed");
    let inputs = vec![
        Input {
            name: "empty.bin".into(),
            data: Vec::new(),
            modified: None,
        },
        Input {
            name: "one_zero.bin".into(),
            data: vec![0],
            modified: None,
        },
        Input {
            name: "thousand_zeros.bin".into(),
            data: vec![0; 1000],
            modified: None,
        },
    ];
    oxzed::create::create(&p, "u", PASSWORD, &inputs).expect("creation");

    let meta = oxzed::read_metadata(&p).expect("metadata");
    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
    let mut c = oxzed::cfb::Container::open(&p).expect("container");

    for input in &inputs {
        let e = meta
            .entries
            .iter()
            .find(|e| extract::filename(&meta, &key, e).ok().as_deref() == Some(&input.name))
            .expect("entry");
        let got = extract::file_contents(&mut c, &meta, &key, e).expect("content");
        assert_eq!(got, input.data, "{:?}", input.name);
    }
}

/// Builds minimal metadata with the requested hierarchy.
fn meta_with(entries: Vec<(Vec<u8>, Vec<u8>, bool)>) -> oxzed::meta::Metadata {
    use oxzed::meta::{Entry, ExtraProps, GlobalProps, Metadata};
    Metadata {
        global: GlobalProps {
            archive_pathname: None,
            mode_code: 104,
            mode: Some(oxzed::crypto::EncryptionMode::CbcCts),
            strength_bytes: 16,
            files_iv: vec![0; 16],
        },
        extra: ExtraProps::default(),
        access: Vec::new(),
        entries: entries
            .into_iter()
            .map(|(file_id, parent_id, is_dir)| Entry {
                file_id,
                parent_id,
                halfanon: None,
                filename_ciphertext: Vec::new(),
                size: None,
                last_write: None,
                is_dir,
                content_seal: None,
                stream_seal: None,
            })
            .collect(),
        property_names: Vec::new(),
    }
}

#[test]
fn cyclic_hierarchy_detected() {
    // A is the parent of B, B is the parent of A: no root.
    let a = vec![1u8; 16];
    let b = vec![2u8; 16];
    let meta = meta_with(vec![(a.clone(), b.clone(), true), (b, a, true)]);
    assert!(
        matches!(meta.hierarchy_order(), Err(Error::HierarchyCycle)),
        "a cycle must be detected rather than looping"
    );
}

/// A chain of directories longer than any real archive is refused, in
/// whichever order the catalog lists it.
#[test]
fn absurd_nesting_is_refused() {
    let id = |i: u32| {
        let mut v = vec![0xAAu8; 12];
        v.extend_from_slice(&(i + 1).to_be_bytes());
        v
    };
    let chain = |n: u32| -> Vec<(Vec<u8>, Vec<u8>, bool)> {
        (0..n)
            .map(|i| (id(i), if i == 0 { Vec::new() } else { id(i - 1) }, true))
            .collect()
    };
    let limit = oxzed::meta::MAX_DEPTH as u32;
    assert!(meta_with(chain(limit)).hierarchy_order().is_ok());

    let deep = chain(20_000);
    let mut reversed = deep.clone();
    reversed.reverse();
    for entries in [deep, reversed] {
        assert!(matches!(
            meta_with(entries).hierarchy_order(),
            Err(Error::HierarchyTooDeep(_))
        ));
    }
}

#[test]
fn orphan_entry_detected() {
    // The referenced parent does not exist in the catalog.
    let meta = meta_with(vec![(vec![1u8; 16], vec![9u8; 16], false)]);
    assert!(matches!(meta.hierarchy_order(), Err(Error::OrphanEntry(_))));
}

#[test]
fn directory_parent_of_itself_detected() {
    let a = vec![7u8; 16];
    let meta = meta_with(vec![(a.clone(), a, true)]);
    assert!(
        meta.hierarchy_order().is_err(),
        "self-parenting must be rejected"
    );
}

#[test]
fn deep_hierarchy_stays_ordered() {
    // A chain of 200 directories, given in reverse order: the sort must still
    // place every parent before its child.
    let ids: Vec<Vec<u8>> = (1..=200u8).map(|i| vec![i; 16]).collect();
    let mut entries: Vec<(Vec<u8>, Vec<u8>, bool)> = Vec::new();
    for i in (1..200).rev() {
        entries.push((ids[i].clone(), ids[i - 1].clone(), true));
    }
    entries.push((ids[0].clone(), vec![0u8; 16], true));

    let meta = meta_with(entries);
    let order = meta.hierarchy_order().expect("valid chain");
    assert_eq!(order.len(), 200);

    let mut seen: Vec<&[u8]> = Vec::new();
    for e in &order {
        if !e.parent_id.iter().all(|&b| b == 0) {
            assert!(
                seen.iter().any(|id| *id == e.parent_id),
                "child before parent"
            );
        }
        seen.push(&e.file_id);
    }
}

#[test]
fn empty_hierarchy_is_accepted() {
    let meta = meta_with(Vec::new());
    assert!(meta.hierarchy_order().expect("empty is valid").is_empty());
}

#[test]
fn directory_without_identifier_rejected() {
    // No `file_id`, no `parent_id`: a root entry that is also its own child.
    // Accepted, it sent the recursive listing into a stack overflow.
    let meta = meta_with(vec![(Vec::new(), Vec::new(), true)]);
    assert!(matches!(
        meta.hierarchy_order(),
        Err(Error::InvalidEntryId(_))
    ));

    let meta = meta_with(vec![(vec![0u8; 16], vec![0u8; 16], true)]);
    assert!(matches!(
        meta.hierarchy_order(),
        Err(Error::InvalidEntryId(_))
    ));
}

#[test]
fn duplicate_identifiers_rejected() {
    // The second directory is the child of the first and shares its
    // identifier, hence also its own child.
    let x = vec![4u8; 16];
    let meta = meta_with(vec![(x.clone(), vec![0u8; 16], true), (x.clone(), x, true)]);
    assert!(matches!(
        meta.hierarchy_order(),
        Err(Error::InvalidEntryId(_))
    ));
}

#[test]
fn entry_whose_parent_is_a_file_is_an_orphan() {
    let file = vec![1u8; 16];
    let meta = meta_with(vec![
        (file.clone(), vec![0u8; 16], false),
        (vec![2u8; 16], file, false),
    ]);
    assert!(
        matches!(meta.hierarchy_order(), Err(Error::OrphanEntry(_))),
        "a file is nobody's parent: this is an orphan, not a cycle"
    );
}

#[test]
fn absurd_oleps_counts_do_not_allocate() {
    // The property count and the dictionary count are read from the file. At
    // 0xffffffff they used to size an allocation of tens of gigabytes, which
    // aborts the process instead of returning an error.
    let valid = oxzed::oleps::build(&[1, 2, 3], &[4, 5, 6]).expect("building");

    // NumProperties: 4 bytes into the property set, which starts at 48.
    let mut props = valid.clone();
    props[52..56].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        oxzed::oleps::parse(&props),
        Err(Error::MalformedOleps(_))
    ));

    // Dictionary entry count: 4 properties, hence an 8 + 4 * 8 byte table,
    // then the 8-byte code page property, then the dictionary.
    let at = 48 + 8 + 4 * 8 + 8;
    assert_eq!(&valid[at..at + 4], &2u32.to_le_bytes(), "dictionary count");
    let mut dict = valid;
    dict[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        oxzed::oleps::parse(&dict),
        Err(Error::MalformedOleps(_))
    ));
}

#[test]
fn duplicate_input_names_refused_at_creation() {
    let p = dir().join("duplicate_names.zed");
    let inputs = vec![
        Input {
            name: "x.txt".into(),
            data: b"one".to_vec(),
            modified: None,
        },
        Input {
            name: "x.txt".into(),
            data: b"two".to_vec(),
            modified: None,
        },
    ];
    assert!(matches!(
        oxzed::create::create(&p, "u", PASSWORD, &inputs),
        Err(Error::DuplicateName(_))
    ));
}

#[test]
fn content_larger_than_declared_is_refused() {
    // 100 kB of zeros compress to a few hundred bytes: the shape of a
    // decompression bomb. The catalog's declared size bounds the output.
    let p = dir().join("overrun.zed");
    let inputs = vec![Input {
        name: "zeros.bin".into(),
        data: vec![0; 100_000],
        modified: None,
    }];
    oxzed::create::create(&p, "u", PASSWORD, &inputs).expect("creation");

    let mut meta = oxzed::read_metadata(&p).expect("metadata");
    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
    let mut c = oxzed::cfb::Container::open(&p).expect("container");

    let got = extract::file_contents(&mut c, &meta, &key, &meta.entries[0]).expect("content");
    assert_eq!(got.len(), 100_000, "the declared size itself is accepted");

    meta.entries[0].size = Some(1_000);
    assert!(matches!(
        extract::file_contents(&mut c, &meta, &key, &meta.entries[0]),
        Err(Error::Decompression(_))
    ));
}
