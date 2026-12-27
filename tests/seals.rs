//! Differential test of the `_seals` derivation.
//!
//! The pair sealing each metadata object is `(SHA-256, HMAC-SHA-256)`, the MAC
//! being keyed by the secondary key of the `801c0600` block. This test checks
//! the recipe against the digests the **official client** wrote, on every
//! fixture available: the three pairs must be reproduced exactly.
//!
//! This is the check that keeps `src/seals.rs` honest. Without it, the module
//! would rest on a one-off run of `examples/seal_search.rs`.
//!
//! The fixtures are not versioned; these tests skip themselves when absent.

use std::io::Read;
use std::path::{Path, PathBuf};

use oxzed::seals::{self, Verdict};
use oxzed::tlv::{Tag, Tlv};

const PASSWORD: &str = "ChangeMe!";

const T_CTLFILE_SHA: Tag = Tag::new([0x80, 0x12, 0x05, 0x00]);
const T_CTLFILE_MAC: Tag = Tag::new([0x80, 0x13, 0x05, 0x00]);
const T_CATALOG_SHA: Tag = Tag::new([0x80, 0x14, 0x05, 0x00]);
const T_CATALOG_MAC: Tag = Tag::new([0x80, 0x15, 0x05, 0x00]);
const T_PROP0005_SHA: Tag = Tag::new([0x00, 0x16, 0x05, 0x00]);
const T_PROP0005_MAC: Tag = Tag::new([0x00, 0x17, 0x05, 0x00]);

fn fixtures() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    ["test1.zed", "test2.zed", "test3.zed", "test4.zed"]
        .iter()
        .map(|n| dir.join(n))
        .filter(|p| p.exists())
        .collect()
}

/// Reads the `prop0005` stream of the auxiliary property set, which the 2017
/// specification does not describe. Looked up by suffix: only that part of its
/// path is stable.
fn prop0005(path: &Path) -> Option<Vec<u8>> {
    let mut comp = cfb::CompoundFile::open(std::fs::File::open(path).ok()?).ok()?;
    let found = comp
        .walk()
        .filter(|e| e.is_stream())
        .map(|e| e.path().to_string_lossy().to_string())
        .find(|p| p.contains("prop0005"))?;
    let mut buf = Vec::new();
    comp.open_stream(&found).ok()?.read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Everything one fixture provides: the sealed objects, the seal key, and the
/// `_seals` property as the client wrote it.
struct Case {
    label: String,
    ctlfile_blob: Vec<u8>,
    catalog: Vec<u8>,
    prop0005: Option<Vec<u8>>,
    seal_key: Vec<u8>,
    seals_raw: Vec<u8>,
}

fn load(path: &Path) -> Case {
    let label = path.file_name().unwrap().to_string_lossy().to_string();

    let mut container = oxzed::cfb::Container::open(path).expect("container");
    let props =
        oxzed::oleps::parse(&container.metadata_stream().expect("metadata stream")).expect("OLEPS");

    let ctlfile_blob = props.get("_ctlfile").expect("_ctlfile").to_vec();
    let catalog = props.get("_catalog").expect("_catalog").to_vec();
    let seals_raw = props.get("_seals").expect("_seals").to_vec();

    let plain = oxzed::meta::deobfuscate_ctlfile(&ctlfile_blob).expect("deobfuscation");
    let meta = oxzed::read_metadata(path).expect("metadata");
    let archive_key = oxzed::extract::unlock(&meta, None, PASSWORD).expect("unlock");
    let seal_key = seals::seal_key(&plain, &archive_key).expect("secondary key");

    Case {
        label,
        ctlfile_blob,
        catalog,
        prop0005: prop0005(path),
        seal_key: seal_key.to_vec(),
        seals_raw,
    }
}

/// The derivation must reproduce the client's six digests, on every fixture.
#[test]
fn pairs_reproduce_the_official_client() {
    let paths = fixtures();
    if paths.is_empty() {
        eprintln!("fixtures missing, test skipped");
        return;
    }

    for path in &paths {
        let c = load(path);
        let seals = Tlv::parse(&c.seals_raw).expect("_seals TLV");

        let expect = |tag: Tag| -> Vec<u8> {
            seals
                .get(tag)
                .unwrap_or_else(|| panic!("{}: {tag} missing from _seals", c.label))
                .to_vec()
        };

        let objects: [(&str, &[u8], Tag, Tag); 3] = [
            ("_ctlfile", &c.ctlfile_blob, T_CTLFILE_SHA, T_CTLFILE_MAC),
            ("_catalog", &c.catalog, T_CATALOG_SHA, T_CATALOG_MAC),
            (
                "prop0005",
                c.prop0005.as_deref().unwrap_or_default(),
                T_PROP0005_SHA,
                T_PROP0005_MAC,
            ),
        ];

        let mut checked = 0;
        for (name, object, sha_tag, mac_tag) in objects {
            if object.is_empty() {
                eprintln!("{}: {name} absent from the container", c.label);
                continue;
            }
            let (sha, mac) = seals::pair(&c.seal_key, object);
            assert_eq!(
                hex::encode(sha),
                hex::encode(expect(sha_tag)),
                "{}: SHA-256 of {name}",
                c.label
            );
            assert_eq!(
                hex::encode(mac),
                hex::encode(expect(mac_tag)),
                "{}: HMAC-SHA-256 of {name} under the secondary key",
                c.label
            );
            checked += 1;
        }
        assert_eq!(checked, 3, "{}: three objects must be sealed", c.label);
    }

    eprintln!("{} fixture(s) checked", paths.len());
}

/// `verify` must pronounce every object of an untouched archive valid.
#[test]
fn verify_accepts_an_intact_archive() {
    let Some(path) = fixtures().into_iter().next() else {
        eprintln!("fixtures missing, test skipped");
        return;
    };
    let c = load(&path);

    let verdicts = seals::verify(
        &c.seals_raw,
        &c.seal_key,
        &c.ctlfile_blob,
        &c.catalog,
        c.prop0005.as_deref(),
    )
    .expect("verification");

    for (name, verdict) in verdicts {
        assert_eq!(verdict, Verdict::Valid, "{name} of an intact archive");
    }
}

/// A single flipped bit in a sealed object must be caught, and only there.
#[test]
fn verify_catches_a_modified_object() {
    let Some(path) = fixtures().into_iter().next() else {
        eprintln!("fixtures missing, test skipped");
        return;
    };
    let c = load(&path);

    let mut tampered = c.catalog.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;

    let verdicts = seals::verify(
        &c.seals_raw,
        &c.seal_key,
        &c.ctlfile_blob,
        &tampered,
        c.prop0005.as_deref(),
    )
    .expect("verification");

    assert_eq!(verdicts[0].1, Verdict::Valid, "_ctlfile untouched");
    assert_eq!(verdicts[1].1, Verdict::Altered, "_catalog modified");
    assert_eq!(verdicts[2].1, Verdict::Valid, "prop0005 untouched");
}

/// A wrong seal key must not validate anything: the MAC is what binds the
/// seals to the archive's creator.
#[test]
fn verify_rejects_a_wrong_seal_key() {
    let Some(path) = fixtures().into_iter().next() else {
        eprintln!("fixtures missing, test skipped");
        return;
    };
    let c = load(&path);

    let mut wrong = c.seal_key.clone();
    wrong[0] ^= 0xff;

    let verdicts = seals::verify(
        &c.seals_raw,
        &wrong,
        &c.ctlfile_blob,
        &c.catalog,
        c.prop0005.as_deref(),
    )
    .expect("verification");

    for (name, verdict) in verdicts {
        assert_eq!(verdict, Verdict::Altered, "{name} under a wrong key");
    }
}

/// The seals of an archive **oxzed** produces must validate under the key
/// oxzed wrapped: the writing side of the same recipe.
#[test]
fn created_archive_seals_itself_consistently() {
    let dir = std::env::temp_dir().join("oxzed-seals-test");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("sealed.zed");

    oxzed::create::create(
        &path,
        "me",
        "pw",
        &[oxzed::create::Input {
            name: "a.txt".into(),
            data: b"content".to_vec(),
            modified: None,
        }],
    )
    .expect("create");

    let mut container = oxzed::cfb::Container::open(&path).expect("container");
    let props = oxzed::oleps::parse(&container.metadata_stream().expect("stream")).expect("OLEPS");
    let ctlfile_blob = props.get("_ctlfile").expect("_ctlfile").to_vec();
    let catalog = props.get("_catalog").expect("_catalog").to_vec();
    let seals_raw = props.get("_seals").expect("_seals").to_vec();

    let plain = oxzed::meta::deobfuscate_ctlfile(&ctlfile_blob).expect("deobfuscation");
    let meta = oxzed::read_metadata(&path).expect("metadata");
    let archive_key = oxzed::extract::unlock(&meta, None, "pw").expect("unlock");
    let seal_key = seals::seal_key(&plain, &archive_key).expect("secondary key");

    let verdicts =
        seals::verify(&seals_raw, &seal_key, &ctlfile_blob, &catalog, None).expect("verification");

    assert_eq!(verdicts[0].1, Verdict::Valid, "_ctlfile we sealed");
    assert_eq!(verdicts[1].1, Verdict::Valid, "_catalog we sealed");
    // We emit no auxiliary property set, so nothing seals `prop0005`.
    assert_eq!(verdicts[2].1, Verdict::Absent, "prop0005 not emitted");

    std::fs::remove_file(&path).ok();
}

/// With a reference archive, the auxiliary property set is present, so the
/// third seal pair is computable: all six digests must then verify.
#[test]
fn template_archive_seals_all_three_objects() {
    let Some(reference) = fixtures().into_iter().next() else {
        eprintln!("fixtures missing, test skipped");
        return;
    };

    let dir = std::env::temp_dir().join("oxzed-seals-template");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("templated.zed");

    let template = oxzed::create::Template::read(&reference).expect("template");
    assert!(
        !template.prop0005.is_empty() && !template.contents.is_empty(),
        "the auxiliary property set must be found in the reference"
    );
    assert!(
        template.seal_root.is_some(),
        "the reference's seal stream must yield its root digest"
    );

    oxzed::create::create_full(
        &path,
        "pw",
        &[oxzed::create::Input {
            name: "a.txt".into(),
            data: b"content".to_vec(),
            modified: None,
        }],
        &oxzed::create::Options {
            login: "me".into(),
            template: Some(template),
            seal_stream: true,
            ..Default::default()
        },
    )
    .expect("create with template");

    // Read it back exactly as the client would: nothing is taken on trust from
    // what we just wrote in memory.
    let mut container = oxzed::cfb::Container::open(&path).expect("container");
    let props = oxzed::oleps::parse(&container.metadata_stream().expect("stream")).expect("OLEPS");
    let ctlfile_blob = props.get("_ctlfile").expect("_ctlfile").to_vec();
    let catalog = props.get("_catalog").expect("_catalog").to_vec();
    let seals_raw = props.get("_seals").expect("_seals").to_vec();

    let aux = container
        .stream_paths()
        .into_iter()
        .find(|p| p.ends_with("/prop0005"))
        .expect("prop0005 written into its storage");
    let prop0005 = container
        .read_stream(&aux)
        .expect("read")
        .expect("prop0005 present");

    let plain = oxzed::meta::deobfuscate_ctlfile(&ctlfile_blob).expect("deobfuscation");
    let meta = oxzed::read_metadata(&path).expect("metadata");
    let archive_key = oxzed::extract::unlock(&meta, None, "pw").expect("unlock");
    let seal_key = seals::seal_key(&plain, &archive_key).expect("secondary key");

    let verdicts = seals::verify(
        &seals_raw,
        &seal_key,
        &ctlfile_blob,
        &catalog,
        Some(&prop0005),
    )
    .expect("verification");

    for (name, verdict) in verdicts {
        assert_eq!(verdict, Verdict::Valid, "{name} sealed with a template");
    }

    // The seal stream must be there and parse back to the root we copied.
    let seal_path = container
        .stream_paths()
        .into_iter()
        .find(|p| p.ends_with(oxzed::create::SEAL_STREAM))
        .expect("seal stream written");
    let written = container
        .read_stream(&seal_path)
        .expect("read")
        .expect("seal stream present");
    assert_eq!(written.len(), 8192, "the client allocates 8,192 bytes");
    assert!(
        seals::stream_root(&written).is_some(),
        "our seal stream must parse the way the client's does"
    );

    std::fs::remove_file(&path).ok();
}

/// Our seal stream must be byte-identical in structure to the client's: same
/// header, same fields, same total size: only the date and the root differ.
#[test]
fn seal_stream_matches_the_client_layout() {
    let Some(path) = fixtures().into_iter().next() else {
        eprintln!("fixtures missing, test skipped");
        return;
    };

    let mut container = oxzed::cfb::Container::open(&path).expect("container");
    let seal_path = container
        .stream_paths()
        .into_iter()
        .find(|p| p.ends_with(oxzed::create::SEAL_STREAM))
        .expect("the fixture has a seal stream");
    let theirs = container
        .read_stream(&seal_path)
        .expect("read")
        .expect("present");

    let root = seals::stream_root(&theirs).expect("their root digest");
    // Rebuild with their own root and their own date, which must reproduce
    // their stream exactly: every other field being a constant we emit.
    let date: [u8; 8] = theirs[28..36].try_into().expect("the FILETIME field");
    let ours = seals::build_stream(&root, date);

    assert_eq!(
        hex::encode(&ours),
        hex::encode(&theirs),
        "our seal stream must reproduce the client's byte for byte"
    );
}

/// The seal stream's root digest, on every fixture: an HMAC-SHA-256 under the
/// secondary key over `SHA-256(container, payload masked) || date`.
#[test]
fn root_digest_reproduces_the_official_client() {
    let paths = fixtures();
    if paths.is_empty() {
        eprintln!("fixtures missing, test skipped");
        return;
    }

    for path in &paths {
        let c = load(path);
        let container = std::fs::read(path).expect("container bytes");

        let at = seals::find_payload(&container)
            .unwrap_or_else(|e| panic!("{}: seal stream payload not found: {e}", c.label));
        let computed = seals::root_digest(&container, at, &c.seal_key)
            .unwrap_or_else(|e| panic!("{}: {e}", c.label));

        let mut stream = std::fs::read(path).expect("container");
        let stored = stream.drain(at + 116..at + 148).collect::<Vec<u8>>();

        assert_eq!(
            hex::encode(computed),
            hex::encode(&stored),
            "{}: root digest of the seal stream",
            c.label
        );
    }
    eprintln!("{} fixture(s) checked", paths.len());
}

/// An archive oxzed creates with `--seal-stream` must carry a root digest that
/// verifies against its own bytes: the writing side of the same formula.
#[test]
fn created_archive_root_digest_verifies() {
    let Some(reference) = fixtures().into_iter().next() else {
        eprintln!("fixtures missing, test skipped");
        return;
    };

    let dir = std::env::temp_dir().join("oxzed-root-digest");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("sealed.zed");

    oxzed::create::create_full(
        &path,
        "pw",
        &[oxzed::create::Input {
            name: "a.txt".into(),
            data: b"content".to_vec(),
            modified: None,
        }],
        &oxzed::create::Options {
            login: "me".into(),
            template: Some(oxzed::create::Template::read(&reference).expect("template")),
            seal_stream: true,
            ..Default::default()
        },
    )
    .expect("create");

    let container = std::fs::read(&path).expect("container");
    let at = seals::find_payload(&container).expect("our own payload");

    // The seal key has to come out of the archive the way the client would
    // take it, not from what we remember writing.
    let mut c = oxzed::cfb::Container::open(&path).expect("container");
    let props = oxzed::oleps::parse(&c.metadata_stream().expect("stream")).expect("OLEPS");
    let plain = oxzed::meta::deobfuscate_ctlfile(props.get("_ctlfile").expect("_ctlfile"))
        .expect("deobfuscation");
    let meta = oxzed::read_metadata(&path).expect("metadata");
    let key = oxzed::extract::unlock(&meta, None, "pw").expect("unlock");
    let seal_key = seals::seal_key(&plain, &key).expect("secondary key");

    let computed = seals::root_digest(&container, at, &seal_key).expect("root digest");
    assert_eq!(
        hex::encode(computed),
        hex::encode(&container[at + 116..at + 148]),
        "the root digest we wrote must verify against the container we wrote"
    );
    assert_ne!(
        computed, [0u8; 32],
        "a zero digest would mean the placeholder was never replaced"
    );

    std::fs::remove_file(&path).ok();
}

/// The root digest's message: one SHA-256 per 1 MiB segment, then the date.
///
/// Written out independently of `seals::root_digest`, from the formula the
/// official client accepts, on a buffer that needs no archive at all.
#[test]
fn root_digest_hashes_one_mebibyte_segments() {
    use oxzed::crypto::mac::hmac_sha256;
    use sha2::{Digest, Sha256};

    let key = [0x42u8; 16];
    let payload_at = 4096;

    for len in [
        20_000,
        seals::SEGMENT_SIZE,
        seals::SEGMENT_SIZE + 1,
        2 * seals::SEGMENT_SIZE,
        2 * seals::SEGMENT_SIZE + 4096,
    ] {
        let container: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        let date: [u8; 8] = container[payload_at + 28..payload_at + 36]
            .try_into()
            .expect("8 bytes");

        let mut masked = container.clone();
        masked[payload_at..payload_at + seals::PAYLOAD_LEN].fill(seals::MASK);

        let mut message = Vec::new();
        for segment in masked.chunks(seals::SEGMENT_SIZE) {
            message.extend_from_slice(&Sha256::digest(segment));
        }
        assert_eq!(
            message.len() / 32,
            len.div_ceil(seals::SEGMENT_SIZE),
            "an exact multiple of the segment size adds no empty segment"
        );
        message.extend_from_slice(&date);

        assert_eq!(
            seals::root_digest(&container, payload_at, &key).expect("root digest"),
            hmac_sha256(&key, &message),
            "{len}-byte container"
        );

        let mut whole = Sha256::digest(&masked).to_vec();
        whole.extend_from_slice(&date);
        let single = hmac_sha256(&key, &whole);
        let got = seals::root_digest(&container, payload_at, &key).expect("root digest");
        if len <= seals::SEGMENT_SIZE {
            assert_eq!(got, single, "{len}-byte container, one segment");
        } else {
            assert_ne!(got, single, "{len}-byte container, several segments");
        }
    }
}

/// An archive larger than 1 MiB seals itself with the segmented digest.
#[test]
fn large_created_archive_root_digest_verifies() {
    let dir = std::env::temp_dir().join("oxzed-root-digest-large");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("large.zed");

    // Incompressible, so the container really exceeds two segments.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let data: Vec<u8> = (0..2_300_000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    oxzed::create::create(
        &path,
        "me",
        "pw",
        &[oxzed::create::Input {
            name: "large.bin".into(),
            data,
            modified: None,
        }],
    )
    .expect("create");

    let container = std::fs::read(&path).expect("container");
    assert!(container.len() > 2 * seals::SEGMENT_SIZE, "three segments");
    let at = seals::find_payload(&container).expect("our own payload");

    let mut c = oxzed::cfb::Container::open(&path).expect("container");
    let props = oxzed::oleps::parse(&c.metadata_stream().expect("stream")).expect("OLEPS");
    let plain = oxzed::meta::deobfuscate_ctlfile(props.get("_ctlfile").expect("_ctlfile"))
        .expect("deobfuscation");
    let meta = oxzed::read_metadata(&path).expect("metadata");
    let key = oxzed::extract::unlock(&meta, None, "pw").expect("unlock");
    let seal_key = seals::seal_key(&plain, &key).expect("secondary key");

    assert_eq!(
        hex::encode(seals::root_digest(&container, at, &seal_key).expect("root digest")),
        hex::encode(&container[at + 116..at + 148]),
    );
    std::fs::remove_file(&path).ok();
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

/// Both seals of one file, as ZED! FREE 2026.3.6 wrote them: the key, the
/// file identifier and the 25-byte stream come from an archive of that client
/// holding the 17 bytes `hello from oxzed\n`. No fixture needed.
#[test]
fn file_seal_reproduces_the_client() {
    let key = unhex("2ca0e19aa970c0f5ec28e466cdc38ab6");
    let file_id = unhex("21c9f906d09c3644ea9ac77ce4057800");
    let stream = unhex("9984f9bf9ae07d9de1eed1ee8a6d71c0e569100afb1abb28a9");

    assert_eq!(
        hex::encode(seals::file_seal(&key, &file_id, &stream)),
        "1bd812a28cbb43f8646d7f15677423467935fc8dd0a5d9df36b792d04d8d5a9e"
    );
    assert_eq!(
        hex::encode(seals::file_seal(&key, &file_id, b"hello from oxzed\n")),
        "5322bafd19fd480ceb5bada86c2349538f92d47b43f0b1061a88728983ecdbae"
    );
}

/// What the seal is made to catch: a block changed, two blocks swapped, a
/// file's data served under another file's identifier, another key.
#[test]
fn file_seal_binds_blocks_order_file_and_key() {
    let key = [7u8; 16];
    let id = [1u8; 16];
    let block = seals::FILE_SEAL_BLOCK;
    let data: Vec<u8> = (0..3 * block + 10).map(|i| (i % 251) as u8).collect();
    let reference = seals::file_seal(&key, &id, &data);

    let mut flipped = data.clone();
    flipped[2 * block + 3] ^= 1;
    assert_ne!(seals::file_seal(&key, &id, &flipped), reference);

    // Same blocks, first two exchanged: the XOR alone would not see it, the
    // index hashed with each block does.
    let mut swapped = data.clone();
    let (a, b) = swapped.split_at_mut(block);
    a.swap_with_slice(&mut b[..block]);
    assert_ne!(seals::file_seal(&key, &id, &swapped), reference);

    assert_ne!(seals::file_seal(&key, &[2u8; 16], &data), reference);
    assert_ne!(seals::file_seal(&[8u8; 16], &id, &data), reference);

    // Truncating at a block boundary drops a digest from the XOR.
    assert_ne!(seals::file_seal(&key, &id, &data[..3 * block]), reference);
    // Empty data still has a seal, and it depends on the file.
    assert_ne!(
        seals::file_seal(&key, &id, b""),
        seals::file_seal(&key, &[2u8; 16], b"")
    );

    assert_eq!(
        seals::check_file_seal(&key, &id, Some(&reference), &data),
        seals::Verdict::Valid
    );
    assert_eq!(
        seals::check_file_seal(&key, &id, Some(&reference), &flipped),
        seals::Verdict::Altered
    );
    assert_eq!(
        seals::check_file_seal(&key, &id, None, &data),
        seals::Verdict::Absent
    );
}
