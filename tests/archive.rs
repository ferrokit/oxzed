//! The high-level API, `oxzed::Archive`: what an application built on the
//! library calls.

use std::path::PathBuf;

use oxzed::create::{create, create_with, Input, Options};
use oxzed::seals::{Defect, Verdict};
use oxzed::{Archive, Error};

mod tamper;

const PASSWORD: &str = "ChangeMe!";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join("oxzed-archive").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temporary directory");
    d
}

/// Incompressible, so that the stored stream spans several blocks.
fn noise(n: usize) -> Vec<u8> {
    (0..n as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

#[test]
fn an_archive_is_opened_unlocked_and_read() {
    let path = dir("read").join("a.zed");
    let files = [
        Input::new("notes.txt", b"hello".to_vec()),
        Input::new("data.bin", noise(5000)).modified(1_580_601_600),
    ];
    create(&path, "alice", PASSWORD, &files).expect("creation");

    let archive = Archive::open(&path).expect("open");
    assert_eq!(archive.path(), path);
    assert_eq!(archive.accesses().len(), 1);
    assert_eq!(archive.access_for(None).expect("access").login, "alice");
    assert_eq!(archive.metadata().entries.len(), 2);

    let mut unlocked = archive.unlock(None, PASSWORD).expect("unlock");
    assert!(unlocked.defects().expect("defects").is_empty());

    let items = unlocked.items().expect("items");
    assert_eq!(items.len(), 2);
    for (item, file) in items.iter().zip(&files) {
        assert_eq!(item.name(), file.name);
        assert_eq!(item.path(), std::path::Path::new(&file.name));
        assert!(!item.is_dir());
        assert_eq!(item.size(), Some(file.data.len() as u64));
        assert_eq!(unlocked.read(item).expect("read"), file.data);

        let contents = unlocked.read_contents(item).expect("contents");
        assert_eq!(contents.stream_seal, Verdict::Valid);
        assert_eq!(contents.content_seal, Verdict::Valid);
    }
    assert_eq!(items[1].modified(), Some(1_580_601_600));
}

#[test]
fn a_wrong_password_or_login_is_told_apart() {
    let path = dir("refusals").join("a.zed");
    create(
        &path,
        "alice",
        PASSWORD,
        &[Input::new("a.txt", b"x".to_vec())],
    )
    .expect("creation");
    let archive = Archive::open(&path).expect("open");

    assert!(matches!(
        archive.unlock(None, "not the password"),
        Err(Error::WrongPassword)
    ));
    assert!(matches!(
        archive.unlock(Some("bob"), PASSWORD),
        Err(Error::NoSuchUser(_))
    ));
    // A failed attempt leaves the archive usable.
    assert!(archive.unlock(Some("alice"), PASSWORD).is_ok());

    oxzed::edit::add_password_access(&path, None, PASSWORD, "bob", "bob's").expect("add-user");
    let archive = Archive::open(&path).expect("open");
    assert!(matches!(
        archive.access_for(None),
        Err(Error::AmbiguousUser(_))
    ));
    assert!(archive.unlock(Some("bob"), "bob's").is_ok());
}

/// The keys an unlocked archive holds must not reach a log.
#[test]
fn debug_output_shows_no_key() {
    let path = dir("debug").join("a.zed");
    create(
        &path,
        "alice",
        PASSWORD,
        &[Input::new("a.txt", b"x".to_vec())],
    )
    .expect("creation");
    let archive = Archive::open(&path).expect("open");
    let unlocked = archive.unlock(None, PASSWORD).expect("unlock");
    let shown = format!("{unlocked:?}");
    assert!(!shown.contains(&format!("{:?}", unlocked.key())), "{shown}");
    assert!(shown.contains("a.zed"), "{shown}");
}

#[test]
fn a_modified_file_is_refused_unless_asked() {
    let path = dir("tampered").join("a.zed");
    create(
        &path,
        "alice",
        PASSWORD,
        &[Input::new("n.bin", noise(4000))],
    )
    .expect("creation");

    // One bit of the stored stream, in its second block.
    let archive = Archive::open(&path).expect("open");
    let stored = {
        let mut container = oxzed::cfb::Container::open(&path).expect("container");
        oxzed::extract::file_stream(&mut container, &archive.metadata().entries[0]).expect("stream")
    };
    let mut raw = std::fs::read(&path).expect("archive");
    let needle = &stored[600..640];
    let at = raw
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("stream bytes in the file");
    raw[at] ^= 0x01;
    std::fs::write(&path, &raw).expect("rewrite");

    let archive = Archive::open(&path).expect("open");
    let mut unlocked = archive.unlock(None, PASSWORD).expect("unlock");
    assert_eq!(unlocked.defects().expect("defects"), [Defect::RootDigest]);

    let items = unlocked.items().expect("items");
    assert!(matches!(
        unlocked.read(&items[0]),
        Err(Error::SealMismatch(name)) if name == "n.bin"
    ));
    // Asked not to refuse, the library reports the seal when the damaged
    // stream still decrypts and decompresses, and the failure otherwise.
    if let Ok(contents) = unlocked.read_unverified(&items[0]) {
        assert_eq!(contents.stream_seal, Verdict::Altered);
    }
}

/// `create` leaves nothing behind under the requested name when it fails,
/// and no temporary file beside it when it succeeds.
#[test]
fn creation_is_all_or_nothing() {
    let d = dir("atomic");
    let path = d.join("a.zed");
    std::fs::write(&path, b"what was there before").expect("placeholder");

    let twice = [
        Input::new("same.txt", b"1".to_vec()),
        Input::new("same.txt", b"2".to_vec()),
    ];
    assert!(matches!(
        create(&path, "alice", PASSWORD, &twice),
        Err(Error::DuplicateName(_))
    ));
    assert_eq!(
        std::fs::read(&path).expect("placeholder"),
        b"what was there before"
    );

    create(
        &path,
        "alice",
        PASSWORD,
        &[Input::new("a.txt", b"x".to_vec())],
    )
    .expect("creation");
    assert!(Archive::open(&path).is_ok());
    let left: Vec<_> = std::fs::read_dir(&d)
        .expect("directory")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(left, [std::ffi::OsString::from("a.zed")]);
}

/// What is unlocked does not borrow the archive it came from, and what it
/// read does not show in a debug print.
#[test]
fn unlocked_stands_on_its_own() {
    fn open(path: &std::path::Path) -> oxzed::Unlocked {
        Archive::open(path)
            .expect("open")
            .unlock(None, PASSWORD)
            .expect("unlock")
    }
    let path = dir("owned").join("a.zed");
    let secret = b"nobody should read this in a log";
    create(
        &path,
        "alice",
        PASSWORD,
        &[Input::new("s.txt", secret.to_vec())],
    )
    .expect("creation");

    let mut unlocked = open(&path);
    assert_eq!(unlocked.archive().accesses().len(), 1);
    let items = unlocked.items().expect("items");
    let contents = unlocked.read_contents(&items[0]).expect("read");
    assert_eq!(contents.data, secret);
    let shown = format!("{contents:?} {:?}", Input::new("s.txt", secret.to_vec()));
    assert!(!shown.contains(&format!("{:?}", secret[0])), "{shown}");
    assert!(shown.contains("len: 32"), "{shown}");
}

/// Removing or hiding the seal stream does not make an archive look intact.
#[test]
fn a_missing_seal_stream_is_a_defect() {
    let path = dir("sealless").join("a.zed");
    create(
        &path,
        "alice",
        PASSWORD,
        &[Input::new("n.bin", noise(3000))],
    )
    .expect("creation");
    let clean = std::fs::read(&path).expect("archive");
    let at = oxzed::seals::find_payload(&clean).expect("seal stream payload");
    let defects = |raw: &[u8]| {
        std::fs::write(&path, raw).expect("rewrite");
        Archive::open(&path)
            .expect("open")
            .unlock(None, PASSWORD)
            .expect("unlock")
            .defects()
            .expect("defects")
    };
    assert!(defects(&clean).is_empty());

    // The payload wiped: nothing vouches for the file any more.
    let mut wiped = clean.clone();
    wiped[at..at + oxzed::seals::PAYLOAD_LEN].fill(0);
    assert_eq!(defects(&wiped), [Defect::NoSealStream]);

    // A second copy of the payload's first bytes, appended as one more
    // sector: which one is the seal stream can no longer be told.
    let mut doubled = clean.clone();
    let mut sector = clean[at..at + 20].to_vec();
    sector.resize(512, 0);
    doubled.extend_from_slice(&sector);
    assert_eq!(defects(&doubled), [Defect::NoSealStream]);
}

/// What `create` does with a destination that already exists.
#[cfg(unix)]
#[test]
fn creation_respects_what_is_already_there() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("existing");
    let path = d.join("a.zed");
    let files = [Input::new("a.txt", b"x".to_vec())];
    let mode =
        |p: &std::path::Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;

    // Refused when asked not to replace, and left as it was.
    std::fs::write(&path, b"before").expect("placeholder");
    let keep = Options::new("alice").overwrite(false);
    assert!(matches!(
        create_with(&path, PASSWORD, &files, &keep),
        Err(Error::AlreadyExists(_))
    ));
    assert_eq!(std::fs::read(&path).expect("placeholder"), b"before");

    // Replaced by default, with the permissions it had.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    create(&path, "alice", PASSWORD, &files).expect("creation");
    assert!(Archive::open(&path).is_ok());
    assert_eq!(mode(&path), 0o600);

    // A read-only file is not replaced.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).expect("chmod");
    let before = std::fs::read(&path).expect("archive");
    assert!(matches!(
        create(&path, "alice", PASSWORD, &files),
        Err(Error::ReadOnly(_))
    ));
    assert_eq!(std::fs::read(&path).expect("archive"), before);

    // A link is followed, to a file that exists or not, and stays a link.
    let link = d.join("link.zed");
    let target = d.join("target.zed");
    std::os::unix::fs::symlink("target.zed", &link).expect("symlink");
    for _ in 0..2 {
        create(&link, "alice", PASSWORD, &files).expect("creation through a link");
        assert!(link
            .symlink_metadata()
            .expect("link")
            .file_type()
            .is_symlink());
        assert!(Archive::open(&target).is_ok());
    }

    // A new archive without `overwrite` is written like any other.
    let fresh = d.join("fresh.zed");
    create_with(&fresh, PASSWORD, &files, &keep).expect("creation");
    assert!(Archive::open(&fresh).is_ok());

    let left = std::fs::read_dir(&d).expect("directory").count();
    assert_eq!(
        left, 4,
        "a.zed, link.zed, target.zed, fresh.zed and no temporary file"
    );
}

/// The seal key sits in `_ctlfile`, which no password protects. Removing it
/// must not turn an archive into one that has nothing to check.
#[test]
fn a_removed_seal_key_is_a_defect_and_the_files_are_refused() {
    let path = dir("keyless").join("a.zed");
    create(
        &path,
        "alice",
        PASSWORD,
        &[Input::new("n.bin", noise(3000))],
    )
    .expect("creation");
    tamper::rewrite_ctlfile(&path, |ctlfile| {
        ctlfile.fields.retain(|f| f.tag != tamper::SEAL_KEY_BLOCK);
    });

    // The password still opens it: the key of the files is elsewhere.
    let archive = Archive::open(&path).expect("open");
    let mut unlocked = archive.unlock(None, PASSWORD).expect("unlock");
    assert_eq!(unlocked.defects().expect("defects"), [Defect::NoSealKey]);

    let items = unlocked.items().expect("items");
    assert!(matches!(unlocked.read(&items[0]), Err(Error::NoSealKey)));
    assert!(matches!(
        unlocked.read_contents(&items[0]),
        Err(Error::NoSealKey)
    ));

    // Asked not to refuse, the library reads it and says nothing was checked.
    let contents = unlocked.read_unverified(&items[0]).expect("read");
    assert_eq!(contents.data, noise(3000));
    assert_eq!(contents.stream_seal, Verdict::Absent);
    assert_eq!(contents.content_seal, Verdict::Absent);
}

/// The seal stream is mostly filler after its 148 bytes. A byte changed there
/// is a change to the file, which the root digest reports: the stream is
/// still there, and saying it is missing would name the wrong defect.
#[test]
fn a_change_in_the_filler_of_the_seal_stream_is_a_root_digest_mismatch() {
    let path = dir("filler").join("a.zed");
    create(
        &path,
        "alice",
        PASSWORD,
        &[Input::new("n.txt", b"n".to_vec())],
    )
    .expect("creation");

    let mut raw = std::fs::read(&path).expect("archive");
    let at = oxzed::seals::find_payload(&raw).expect("seal stream");
    raw[at + oxzed::seals::PAYLOAD_LEN + 4] ^= 1;
    std::fs::write(&path, raw).expect("write");

    let archive = Archive::open(&path).expect("open");
    let unlocked = archive.unlock(None, PASSWORD).expect("unlock");
    assert_eq!(unlocked.defects().expect("defects"), [Defect::RootDigest]);
}

/// `_ctlfile` takes no password to rewrite. An access that lost a field is
/// not read as one whose field is empty: the archive is damaged, and that is
/// said when it is opened, before any password is asked for.
#[test]
fn an_access_that_lost_a_field_is_a_damaged_archive() {
    let path = dir("access").join("a.zed");
    create(
        &path,
        "alice",
        PASSWORD,
        &[Input::new("n.txt", b"n".to_vec())],
    )
    .expect("creation");
    tamper::rewrite_ctlfile(&path, |ctlfile| {
        tamper::drop_from_accesses(ctlfile, tamper::PBE_SALT);
    });

    match Archive::open(&path) {
        Err(Error::Damaged(why)) => assert!(why.contains("pbe_salt"), "{why}"),
        other => panic!("the archive was not refused: {:?}", other.map(|_| ())),
    }
    assert!(matches!(
        oxzed::read_metadata(&path),
        Err(Error::Damaged(_))
    ));
}
