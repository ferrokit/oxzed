//! Format edge cases, as `create` → `extract` round trips.
//!
//! The sizes are not chosen at random: they bracket the boundaries where the
//! format changes behaviour.
//!
//! - **16 bytes**: below (and at 16 inclusive) CTS mode falls back to STREAM.
//! - **512 bytes**: size of stream chunks, each with its own derived IV.
//! - **8 bytes**: floor of a zlib stream, hence the minimum size of an
//!   encrypted content even for an empty file.

use oxzed::create::Input;
use oxzed::extract;

// Deliberately non-ASCII: exercises the UTF-16BE password encoding.
const PASSWORD: &str = "Password with accents é à & symbols #42";

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("oxzed-edge-cases");
    std::fs::create_dir_all(&dir).expect("temporary directory");
    dir.join(name)
}

/// Creates an archive, reads it back, and checks every file byte for byte.
fn round_trip(archive_name: &str, inputs: &[Input]) {
    let path = tmp(archive_name);
    oxzed::create::create(&path, "witness", PASSWORD, inputs).expect("creation");

    let meta = oxzed::read_metadata(&path).expect("metadata");
    assert_eq!(meta.entries.len(), inputs.len(), "number of entries");

    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
    let mut container = oxzed::cfb::Container::open(&path).expect("container");

    for input in inputs {
        let entry = meta
            .entries
            .iter()
            .find(|e| extract::filename(&meta, &key, e).ok().as_deref() == Some(&input.name))
            .unwrap_or_else(|| panic!("entry {:?} missing from the archive", input.name));

        assert_eq!(
            entry.size,
            Some(input.data.len() as u64),
            "{:?}: size declared in the catalog",
            input.name
        );

        let got = extract::file_contents(&mut container, &meta, &key, entry)
            .unwrap_or_else(|e| panic!("{:?}: decryption failed: {e}", input.name));
        assert_eq!(
            got.len(),
            input.data.len(),
            "{:?}: length after decryption",
            input.name
        );
        assert!(got == input.data, "{:?}: content altered", input.name);
    }

    let _ = std::fs::remove_file(&path);
}

fn pattern(n: usize) -> Vec<u8> {
    // Deterministic pseudo-random: incompressible without depending on an RNG.
    let mut v = Vec::with_capacity(n);
    let mut x: u32 = 0x1234_5678;
    for _ in 0..n {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        v.push((x >> 24) as u8);
    }
    v
}

#[test]
fn sizes_around_boundaries() {
    // 0 and 1 bracket the zlib floor; 15/16/17 the STREAM↔CTS switch;
    // 511/512/513 and 1023/1024/1025 the chunk boundaries.
    let sizes = [
        0usize, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 255, 511, 512, 513, 1023, 1024, 1025, 2047,
        2048, 4096, 5000,
    ];
    let inputs: Vec<Input> = sizes
        .iter()
        .map(|&n| Input {
            name: format!("size_{n:05}.bin"),
            data: pattern(n),
            modified: None,
        })
        .collect();
    round_trip("boundaries.zed", &inputs);
}

#[test]
fn compressible_and_incompressible_contents() {
    let inputs = vec![
        // All zeros: compresses to a few bytes, so the encrypted stream is
        // much shorter than the declared plaintext.
        Input {
            name: "zeros_64k.bin".into(),
            data: vec![0u8; 65_536],
            modified: None,
        },
        // Repetitive text: highly compressible.
        Input {
            name: "repetitive.txt".into(),
            data: "abcdefgh".repeat(8_000).into_bytes(),
            modified: None,
        },
        // Incompressible: the zlib stream is longer than the plaintext.
        Input {
            name: "random_64k.bin".into(),
            data: pattern(65_536),
            modified: None,
        },
        // Just below then just above one chunk, once compressed.
        Input {
            name: "medium.bin".into(),
            data: pattern(700),
            modified: None,
        },
    ];
    round_trip("compression.zed", &inputs);
}

#[test]
fn unicode_and_long_filenames() {
    let inputs = vec![
        // Deliberately non-ASCII names.
        Input {
            name: "accentué-éàüö.txt".into(),
            data: b"accents".to_vec(),
            modified: None,
        },
        Input {
            name: "日本語のファイル.txt".into(),
            data: b"cjk".to_vec(),
            modified: None,
        },
        Input {
            name: "emoji-\u{1F600}-\u{1F512}.bin".into(),
            data: pattern(100),
            modified: None,
        },
        Input {
            name: "spaces and (parentheses) [brackets].txt".into(),
            data: b"punctuation".to_vec(),
            modified: None,
        },
        // Long name: the encrypted name spans several AES blocks.
        Input {
            name: format!("{}.txt", "very_long_name_".repeat(8)),
            data: b"long".to_vec(),
            modified: None,
        },
        // One-character name: the ciphertext is 2 bytes, hence STREAM.
        Input {
            name: "a".into(),
            data: b"short".to_vec(),
            modified: None,
        },
    ];
    round_trip("names.zed", &inputs);
}

#[test]
fn archive_with_many_files() {
    let inputs: Vec<Input> = (0..60)
        .map(|i| Input {
            name: format!("file_{i:03}.dat"),
            data: pattern(i * 37 % 900),
            modified: None,
        })
        .collect();
    round_trip("many.zed", &inputs);
}

#[test]
fn single_large_file() {
    // ~400 KB incompressible: several hundred chunks, including a partial one.
    round_trip("large.zed", &[Input::new("large.bin", pattern(400_000))]);
}

/// Two files with identical contents must produce **different** streams,
/// since the IV is diversified by `file_id`.
#[test]
fn identical_contents_encrypt_differently() {
    let path = tmp("duplicates.zed");
    let data = pattern(1000);
    let inputs = vec![
        Input {
            name: "copy_a.bin".into(),
            data: data.clone(),
            modified: None,
        },
        Input {
            name: "copy_b.bin".into(),
            data: data.clone(),
            modified: None,
        },
    ];
    oxzed::create::create(&path, "witness", PASSWORD, &inputs).expect("creation");

    let meta = oxzed::read_metadata(&path).expect("metadata");
    let mut container = oxzed::cfb::Container::open(&path).expect("container");
    let streams: Vec<Vec<u8>> = meta
        .entries
        .iter()
        .map(|e| {
            let name = e.stream_name().expect("stream name");
            container
                .read_stream(&name)
                .expect("reading")
                .expect("stream present")
        })
        .collect();

    assert_eq!(streams.len(), 2);
    assert_ne!(
        streams[0], streams[1],
        "two identical contents must not yield the same ciphertext"
    );

    // And both still read back correctly.
    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
    for entry in &meta.entries {
        let got = extract::file_contents(&mut container, &meta, &key, entry).expect("content");
        assert_eq!(got, data);
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn unusual_passwords() {
    for pw in [
        "a",                                  // very short
        "0123456789012345678901234567890123", // longer than one UTF-16BE block
        "éàüöñ 日本語 \u{1F512}",             // non-ASCII, including outside the BMP
        "   spaces   ",                       // significant spaces
    ] {
        let path = tmp("pw.zed");
        let inputs = vec![Input {
            name: "x.txt".into(),
            data: b"content".to_vec(),
            modified: None,
        }];
        oxzed::create::create(&path, "u", pw, &inputs).expect("creation");

        let meta = oxzed::read_metadata(&path).expect("metadata");
        let key = extract::unlock(&meta, None, pw)
            .unwrap_or_else(|e| panic!("password {pw:?} rejected: {e}"));

        let mut container = oxzed::cfb::Container::open(&path).expect("container");
        let got =
            extract::file_contents(&mut container, &meta, &key, &meta.entries[0]).expect("content");
        assert_eq!(got, b"content");

        // A close variant must be rejected, not accepted by chance.
        assert!(
            matches!(
                extract::unlock(&meta, None, &format!("{pw}x")),
                Err(oxzed::Error::WrongPassword)
            ),
            "variant of {pw:?} wrongly accepted"
        );
        let _ = std::fs::remove_file(&path);
    }
}

/// Same boundaries as in AES-128, with a 32-byte archive key.
///
/// **Internal consistency only**: no official client has given us an AES-256
/// archive. This test checks that our 256-bit paths, derivation truncated to
/// 32 bytes, wrapping of the archive key, CTS and STREAM in AES-256, invert
/// exactly.
#[test]
fn aes256_sizes_around_boundaries() {
    use oxzed::create::KeySize;

    let sizes = [0usize, 1, 15, 16, 17, 511, 512, 513, 1025, 5000];
    let inputs: Vec<Input> = sizes
        .iter()
        .map(|&n| Input {
            name: format!("t256_{n:05}.bin"),
            data: pattern(n),
            modified: None,
        })
        .collect();

    let path = tmp("aes256.zed");
    oxzed::create::create_with(
        &path,
        PASSWORD,
        &inputs,
        &oxzed::create::Options::new("witness").key_size(KeySize::Aes256),
    )
    .expect("AES-256 creation");

    let meta = oxzed::read_metadata(&path).expect("metadata");
    assert_eq!(
        meta.global.strength_bytes, 32,
        "encryption_strength must be 32"
    );

    let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
    assert_eq!(key.len(), 32, "the archive key must be 32 bytes");

    let mut container = oxzed::cfb::Container::open(&path).expect("container");
    for input in &inputs {
        let entry = meta
            .entries
            .iter()
            .find(|e| extract::filename(&meta, &key, e).ok().as_deref() == Some(&input.name))
            .unwrap_or_else(|| panic!("{:?} missing", input.name));
        let got = extract::file_contents(&mut container, &meta, &key, entry).expect("content");
        assert!(got == input.data, "{:?} altered in AES-256", input.name);
    }

    // A wrong password stays distinct.
    assert!(matches!(
        extract::unlock(&meta, None, "not the right one"),
        Err(oxzed::Error::WrongPassword)
    ));
    let _ = std::fs::remove_file(&path);
}

/// An AES-256 archive and an AES-128 archive holding the same file must not be
/// confused: the declared size really drives the derivation.
#[test]
fn aes128_and_aes256_coexist() {
    use oxzed::create::KeySize;

    let data = pattern(3000);
    for (size, expected) in [(KeySize::Aes128, 16u32), (KeySize::Aes256, 32)] {
        let path = tmp(&format!("coexist_{expected}.zed"));
        let inputs = vec![Input {
            name: "f.bin".into(),
            data: data.clone(),
            modified: None,
        }];
        oxzed::create::create_with(
            &path,
            PASSWORD,
            &inputs,
            &oxzed::create::Options::new("u").key_size(size),
        )
        .expect("creation");

        let meta = oxzed::read_metadata(&path).expect("metadata");
        assert_eq!(meta.global.strength_bytes, expected);
        let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
        assert_eq!(key.len() as u32, expected);

        let mut c = oxzed::cfb::Container::open(&path).expect("container");
        let got = extract::file_contents(&mut c, &meta, &key, &meta.entries[0]).expect("content");
        assert_eq!(got, data);
        let _ = std::fs::remove_file(&path);
    }
}

/// Every stream is named with the thirty characters the official client looks
/// for, whatever the random identifier: a shorter name, as stripping trailing
/// zero bytes gave for one identifier in 256, hides the file in the client.
#[test]
fn stream_names_are_thirty_characters() {
    let path = tmp("stream-names.zed");
    let inputs: Vec<Input> = (0..64)
        .map(|i| Input {
            name: format!("f{i}.txt"),
            data: vec![b'x'; i],
            modified: None,
        })
        .collect();
    oxzed::create::create(&path, "witness", PASSWORD, &inputs).expect("creation");

    let meta = oxzed::read_metadata(&path).expect("metadata");
    let mut container = oxzed::cfb::Container::open(&path).expect("container");
    for e in &meta.entries {
        let name = e.stream_name().expect("stream name");
        assert_eq!(name.len(), 30, "stream name {name}");
        assert!(
            container.read_stream(&name).expect("reading").is_some(),
            "stream {name} missing"
        );
    }
    let _ = std::fs::remove_file(&path);
}
