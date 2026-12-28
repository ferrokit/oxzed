//! Differential tests against archives written by **ZED! FREE 2026.3.6**.
//!
//! That version changed two things the 2025.1.14 fixtures could not show:
//!
//! - the password derivation is PBKDF2 with HMAC-SHA-512 (`pkcs12_hashfunc`
//!   = 43) instead of the PKCS#12 one;
//! - one of the two archives is larger than 1 MiB, which is where the seal
//!   stream's root digest starts hashing the container in segments.
//!
//! The fixtures are not versioned; these tests skip themselves when absent.
//! `tests/README.md` says how they were made.

use std::path::PathBuf;

use oxzed::crypto::Derivation;
use oxzed::meta::AccessKind;
use oxzed::{extract, seals};

const PASSWORD: &str = "ChangeMe!";
const LOGIN: &str = "refuser";

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// `(archive, expected file names)` for each fixture present.
fn fixtures() -> Vec<(PathBuf, &'static [&'static str])> {
    let all: [(&str, &'static [&'static str]); 2] = [
        ("zed2026-small.zed", &["hello.txt"]),
        ("zed2026-big.zed", &["big.bin", "hello.txt"]),
    ];
    all.into_iter()
        .map(|(n, files)| (dir().join(n), files))
        .filter(|(p, _)| p.exists())
        .collect()
}

#[test]
fn derivation_is_pbkdf2_sha512() {
    let found = fixtures();
    if found.is_empty() {
        eprintln!("fixtures missing, test skipped");
        return;
    }
    for (path, _) in found {
        let meta = oxzed::read_metadata(&path).expect("metadata");
        assert_eq!(meta.access.len(), 1);
        assert_eq!(meta.access[0].login, LOGIN);
        let AccessKind::Password {
            hashfunc,
            hashfunc_code,
            pbe_iter,
            pba_iter,
            ..
        } = &meta.access[0].kind
        else {
            panic!("password access expected");
        };
        assert_eq!(*hashfunc_code, Some(43));
        assert_eq!(*hashfunc, Some(Derivation::Pbkdf2Sha512));
        assert_eq!((*pbe_iter, *pba_iter), (Some(100_000), Some(200_000)));

        assert!(
            matches!(
                extract::unlock(&meta, None, "wrong password"),
                Err(oxzed::Error::WrongPassword)
            ),
            "the verifier must tell a wrong password from a corrupt archive"
        );
    }
}

#[test]
fn extraction_identical_to_original_plaintext() {
    let found = fixtures();
    if found.is_empty() {
        eprintln!("fixtures missing, test skipped");
        return;
    }
    for (path, expected) in found {
        let meta = oxzed::read_metadata(&path).expect("metadata");
        let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
        let mut container = oxzed::cfb::Container::open(&path).expect("container");

        let mut names = Vec::new();
        for entry in &meta.entries {
            let name = extract::filename(&meta, &key, entry).expect("decrypted name");
            let got = extract::file_contents(&mut container, &meta, &key, entry).expect("content");
            let want = std::fs::read(dir().join("zed2026-plain").join(&name))
                .unwrap_or_else(|e| panic!("reference plaintext {name:?} unreadable: {e}"));
            assert!(got == want, "{name:?} differs from the original plaintext");
            names.push(name);
        }
        names.sort();
        assert_eq!(names, expected, "{}", path.display());
    }
}

/// The root digest the client stored is the one `seals::root_digest` computes,
/// on one segment and on three. This is the comparison with what the client
/// **writes**; the oracle runs only showed what it accepts.
#[test]
fn root_digest_matches_the_client() {
    let found = fixtures();
    if found.is_empty() {
        eprintln!("fixtures missing, test skipped");
        return;
    }
    let mut segments = Vec::new();
    for (path, _) in found {
        let meta = oxzed::read_metadata(&path).expect("metadata");
        let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
        let mut c = oxzed::cfb::Container::open(&path).expect("container");
        let props = oxzed::oleps::parse(&c.metadata_stream().expect("stream")).expect("OLEPS");
        let plain = oxzed::meta::deobfuscate_ctlfile(props.get("_ctlfile").expect("_ctlfile"))
            .expect("deobfuscation");
        let seal_key = seals::seal_key(&plain, &key).expect("secondary key");

        let file = std::fs::read(&path).expect("container");
        let at = seals::find_payload(&file).expect("payload");
        assert_eq!(
            hex::encode(seals::root_digest(&file, at, &seal_key).expect("root digest")),
            hex::encode(&file[at + 116..at + 148]),
            "{}",
            path.display()
        );
        segments.push(file.len().div_ceil(seals::SEGMENT_SIZE));
    }
    if segments.len() == 2 {
        assert_eq!(segments, [1, 3], "one fixture per case");
    }
}

/// The six `_seals` digests the client wrote verify under the recipe
/// established on 2025.1.14: nothing changed there between the two versions.
#[test]
fn seal_pairs_verify() {
    use std::io::Read;

    let found = fixtures();
    if found.is_empty() {
        eprintln!("fixtures missing, test skipped");
        return;
    }
    for (path, _) in found {
        let mut c = oxzed::cfb::Container::open(&path).expect("container");
        let props = oxzed::oleps::parse(&c.metadata_stream().expect("stream")).expect("OLEPS");
        let ctlfile = props.get("_ctlfile").expect("_ctlfile");
        let plain = oxzed::meta::deobfuscate_ctlfile(ctlfile).expect("deobfuscation");
        let meta = oxzed::read_metadata(&path).expect("metadata");
        let key = extract::unlock(&meta, None, PASSWORD).expect("unlock");
        let seal_key = seals::seal_key(&plain, &key).expect("secondary key");

        // Looked up by suffix: only that part of the stream's path is stable.
        let mut comp = cfb::CompoundFile::open(std::fs::File::open(&path).expect("file"))
            .expect("compound file");
        let prop0005 = comp
            .walk()
            .filter(cfb::Entry::is_stream)
            .map(|e| e.path().to_string_lossy().to_string())
            .find(|p| p.contains("prop0005"))
            .map(|p| {
                let mut buf = Vec::new();
                comp.open_stream(&p)
                    .expect("prop0005")
                    .read_to_end(&mut buf)
                    .expect("reading");
                buf
            });
        assert!(prop0005.is_some(), "the 2026 client writes prop0005");

        let verdicts = seals::verify(
            props.get("_seals").expect("_seals"),
            &seal_key,
            ctlfile,
            props.get("_catalog").expect("_catalog"),
            prop0005.as_deref(),
        )
        .expect("verify");
        for (object, verdict) in verdicts {
            assert!(
                matches!(verdict, seals::Verdict::Valid),
                "{}: {object}",
                path.display()
            );
        }
    }
}

/// Every file carries two seals in its catalog entry, one over its content
/// and one over its stream as stored. The client refuses to extract a file
/// whose stream seal is wrong, so the formula has to be the client's own:
/// recompute both for every file the client sealed.
///
/// `zed2026-tree.zed` is what makes this test bite: 32 files whose sizes sit
/// on either side of the 512-byte block, an empty one, and one of 1 MiB.
#[test]
fn file_seals_match_the_client() {
    let names = [
        "zed2026-small.zed",
        "zed2026-big.zed",
        "zed2026-tree.zed",
        "zed2026-cert.zed",
        "zed2026-two-passwords.zed",
    ];
    let found: Vec<PathBuf> = names
        .iter()
        .map(|n| dir().join(n))
        .filter(|p| p.exists())
        .collect();
    if found.is_empty() {
        eprintln!("fixtures missing, test skipped");
        return;
    }
    let mut checked = 0;
    for path in found {
        let meta = oxzed::read_metadata(&path).expect("metadata");
        let key = extract::unlock(&meta, Some(LOGIN), PASSWORD).expect("unlock");
        let mut container = oxzed::cfb::Container::open(&path).expect("container");
        let seal_key = seals::archive_seal_key(&mut container, &key)
            .expect("seal key")
            .expect("a 2026 archive has a seal key");

        for entry in meta.entries.iter().filter(|e| !e.is_dir) {
            let stored = extract::file_stream(&mut container, entry).expect("stream");
            let content =
                extract::file_contents(&mut container, &meta, &key, entry).expect("content");
            assert_eq!(
                seals::check_file_seal(
                    &seal_key,
                    &entry.file_id,
                    entry.stream_seal.as_deref(),
                    &stored
                ),
                seals::Verdict::Valid,
                "stream seal of {:?} in {}",
                entry.halfanon,
                path.display()
            );
            assert_eq!(
                seals::check_file_seal(
                    &seal_key,
                    &entry.file_id,
                    entry.content_seal.as_deref(),
                    &content
                ),
                seals::Verdict::Valid,
                "content seal of {:?} in {}",
                entry.halfanon,
                path.display()
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "no file was checked");
}

/// The client's second access types, read back: a certificate access next to
/// a password one, and two password accesses.
#[test]
fn several_accesses_are_listed_and_usable() {
    let two = dir().join("zed2026-two-passwords.zed");
    if two.exists() {
        let meta = oxzed::read_metadata(&two).expect("metadata");
        let logins: Vec<&str> = meta.access.iter().map(|a| a.login.as_str()).collect();
        assert_eq!(logins, ["refuser", "alice"]);
        // Each password opens the same archive key.
        let a = extract::unlock(&meta, Some("refuser"), PASSWORD).expect("refuser");
        let b = extract::unlock(&meta, Some("alice"), "Alice-Pw-42").expect("alice");
        assert_eq!(*a, *b);
        assert!(extract::unlock(&meta, Some("alice"), PASSWORD).is_err());
        // Without a login the choice is ambiguous, and said so.
        assert!(matches!(
            extract::unlock(&meta, None, PASSWORD),
            Err(oxzed::Error::AmbiguousUser(_))
        ));
    } else {
        eprintln!("fixture missing, part skipped");
    }

    let cert = dir().join("zed2026-cert.zed");
    if cert.exists() {
        let meta = oxzed::read_metadata(&cert).expect("metadata");
        assert_eq!(meta.access.len(), 2);
        assert!(matches!(meta.access[0].kind, AccessKind::Password { .. }));
        let AccessKind::Rsa { certificate } = &meta.access[1].kind else {
            panic!("certificate access expected");
        };
        assert_eq!(meta.access[1].login, "dave");
        // A DER certificate: SEQUENCE, long form length.
        assert_eq!(certificate[..2], [0x30, 0x82]);
        // The password access is the only one of its kind: no login needed.
        extract::unlock(&meta, None, PASSWORD).expect("password access");
    } else {
        eprintln!("fixture missing, part skipped");
    }
}
