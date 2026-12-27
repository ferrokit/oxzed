//! Modifying an archive: `add`, `rm`, `add-user`.
//!
//! Each change must leave an archive that still opens, whose every other file
//! reads back as before, and whose seals hold: the `_seals` pairs, the
//! per-file seals and the root digest over the whole container.
//!
//! The same changes were replayed in ZED! FREE 2026.3.6, on an archive that
//! client wrote and on one oxzed wrote: it opens the result without a warning
//! and extracts it byte for byte, under the added access too. The last test
//! here redoes them on that client's fixture, when present.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use oxzed::create::Input;
use oxzed::seals::Verdict;
use oxzed::{edit, extract, seals, Error};

const PASSWORD: &str = "Edit password é #1";
const LOGIN: &str = "witness";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join("oxzed-edit").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temporary directory");
    d
}

fn input(name: &str, len: usize) -> Input {
    Input {
        name: name.into(),
        data: (0..len).map(|i| (i * 31 % 251) as u8).collect(),
    }
}

/// A fresh archive holding `a.txt`, `b.bin` and `c.bin`.
fn archive(d: &Path) -> (PathBuf, Vec<Input>) {
    let path = d.join("a.zed");
    let inputs = vec![
        input("a.txt", 17),
        input("b.bin", 513),
        input("c.bin", 70_000),
    ];
    oxzed::create::create(&path, LOGIN, PASSWORD, &inputs).expect("creation");
    (path, inputs)
}

/// Names and contents of every file, read with the given secret.
fn contents(path: &Path, login: &str, password: &str) -> Vec<(String, Vec<u8>)> {
    let meta = oxzed::read_metadata(path).expect("metadata");
    let key = extract::unlock(&meta, Some(login), password).expect("unlock");
    let mut c = oxzed::cfb::Container::open(path).expect("container");
    let mut out: Vec<(String, Vec<u8>)> = meta
        .entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| {
            (
                extract::filename(&meta, &key, e).expect("name"),
                extract::file_contents(&mut c, &meta, &key, e).expect("content"),
            )
        })
        .collect();
    out.sort();
    out
}

/// Every seal of the archive holds: the pairs of `_seals`, each file's stream
/// seal and content seal, and the root digest.
fn assert_sealed(path: &Path, login: &str, password: &str) {
    let meta = oxzed::read_metadata(path).expect("metadata");
    let key = extract::unlock(&meta, Some(login), password).expect("unlock");
    let mut c = oxzed::cfb::Container::open(path).expect("container");
    let props = oxzed::oleps::parse(&c.metadata_stream().expect("stream")).expect("oleps");
    let ctl = props.get("_ctlfile").expect("ctlfile");
    let plain = oxzed::meta::deobfuscate_ctlfile(ctl).expect("deobfuscation");
    let seal_key = seals::seal_key(&plain, &key).expect("seal key");

    let prop0005 = c
        .stream_paths()
        .into_iter()
        .find(|p| p.ends_with("/prop0005"))
        .map(|p| c.read_stream(&p).expect("reading").expect("prop0005"));
    let verdicts = seals::verify(
        props.get("_seals").expect("seals"),
        &seal_key,
        ctl,
        props.get("_catalog").expect("catalog"),
        prop0005.as_deref(),
    )
    .expect("verify");
    for (object, verdict) in verdicts {
        assert_ne!(verdict, Verdict::Altered, "seal of {object}");
    }

    for e in meta.entries.iter().filter(|e| !e.is_dir) {
        let stream = extract::file_stream(&mut c, e).expect("stream");
        assert_eq!(
            seals::check_file_seal(&seal_key, &e.file_id, e.stream_seal.as_deref(), &stream),
            Verdict::Valid
        );
        let data = extract::file_contents(&mut c, &meta, &key, e).expect("content");
        assert_eq!(
            seals::check_file_seal(&seal_key, &e.file_id, e.content_seal.as_deref(), &data),
            Verdict::Valid
        );
    }

    let file = std::fs::read(path).expect("reading the archive");
    let at = seals::find_payload(&file).expect("seal stream payload");
    let stored = c
        .read_stream(oxzed::create::SEAL_STREAM)
        .expect("reading")
        .and_then(|s| seals::stream_root(&s))
        .expect("stored root digest");
    assert_eq!(
        stored,
        seals::root_digest(&file, at, &seal_key).expect("root digest")
    );
}

#[test]
fn add_keeps_what_was_there() {
    let d = dir("add");
    let (path, mut inputs) = archive(&d);
    let added = vec![
        input("new.txt", 6),
        input("empty", 0),
        input("big.bin", 1_100_000),
    ];

    edit::add_files(&path, None, PASSWORD, &added).expect("add");

    inputs.extend(added);
    let mut want: Vec<(String, Vec<u8>)> = inputs.into_iter().map(|i| (i.name, i.data)).collect();
    want.sort();
    assert_eq!(contents(&path, LOGIN, PASSWORD), want);
    assert_sealed(&path, LOGIN, PASSWORD);
}

#[test]
fn add_refuses_a_name_already_there_and_writes_nothing() {
    let d = dir("add-duplicate");
    let (path, _) = archive(&d);
    let before = std::fs::read(&path).expect("reading");

    let err = edit::add_files(
        &path,
        None,
        PASSWORD,
        &[input("x.txt", 3), input("a.txt", 3)],
    );
    assert!(matches!(err, Err(Error::DuplicateName(n)) if n == "a.txt"));
    let err = edit::add_files(
        &path,
        None,
        PASSWORD,
        &[input("x.txt", 3), input("x.txt", 4)],
    );
    assert!(matches!(err, Err(Error::DuplicateName(_))));
    let err = edit::add_files(&path, None, "not the password", &[input("x.txt", 3)]);
    assert!(matches!(err, Err(Error::WrongPassword)));

    assert_eq!(std::fs::read(&path).expect("reading"), before);
    let left: Vec<_> = std::fs::read_dir(&d).expect("listing").collect();
    assert_eq!(left.len(), 1, "no temporary file is left behind");
}

/// A half-anonymized name freed by a removal is not handed out again: the
/// next file takes the number above the highest one in use.
#[test]
fn added_files_get_fresh_half_anonymized_names() {
    let d = dir("halfanon");
    let (path, _) = archive(&d);
    edit::remove_files(&path, None, PASSWORD, &["b.bin".into()]).expect("rm");
    edit::add_files(
        &path,
        None,
        PASSWORD,
        &[input("d.bin", 9), input("e.txt", 9)],
    )
    .expect("add");

    let meta = oxzed::read_metadata(&path).expect("metadata");
    let mut names: Vec<String> = meta
        .entries
        .iter()
        .filter_map(|e| e.halfanon.clone())
        .collect();
    names.sort();
    assert_eq!(names, ["File1.txt", "File2.bin", "File2.txt", "File3.bin"]);
}

#[test]
fn rm_removes_the_entry_and_its_stream() {
    let d = dir("rm");
    let (path, inputs) = archive(&d);
    let streams_before = oxzed::cfb::Container::open(&path)
        .expect("container")
        .stream_names()
        .len();

    let removed =
        edit::remove_files(&path, None, PASSWORD, &["b.bin".into(), "./c.bin".into()]).expect("rm");
    assert_eq!(removed, ["b.bin", "c.bin"]);

    assert_eq!(
        contents(&path, LOGIN, PASSWORD),
        [(inputs[0].name.clone(), inputs[0].data.clone())]
    );
    let streams_after = oxzed::cfb::Container::open(&path)
        .expect("container")
        .stream_names()
        .len();
    assert_eq!(streams_after, streams_before - 2);
    assert_sealed(&path, LOGIN, PASSWORD);

    // The archive can be emptied, and filled again.
    edit::remove_files(&path, None, PASSWORD, &["a.txt".into()]).expect("rm of the last file");
    assert!(contents(&path, LOGIN, PASSWORD).is_empty());
    edit::add_files(&path, None, PASSWORD, &[input("again.txt", 40)]).expect("add");
    assert_eq!(contents(&path, LOGIN, PASSWORD).len(), 1);
    assert_sealed(&path, LOGIN, PASSWORD);
}

#[test]
fn rm_of_an_unknown_name_writes_nothing() {
    let d = dir("rm-unknown");
    let (path, _) = archive(&d);
    let before = std::fs::read(&path).expect("reading");

    let err = edit::remove_files(&path, None, PASSWORD, &["a.txt".into(), "nope.txt".into()]);
    assert!(matches!(err, Err(Error::NoSuchFile(n)) if n == "nope.txt"));
    assert_eq!(std::fs::read(&path).expect("reading"), before);
}

#[test]
fn added_user_opens_the_archive() {
    let d = dir("add-user");
    let (path, inputs) = archive(&d);
    let mut want: Vec<(String, Vec<u8>)> = inputs.into_iter().map(|i| (i.name, i.data)).collect();
    want.sort();

    edit::add_password_access(&path, None, PASSWORD, "bob", "Bob's own").expect("add-user");

    let meta = oxzed::read_metadata(&path).expect("metadata");
    assert_eq!(meta.access.len(), 2);
    assert!(meta.access[0].is_admin);
    assert!(
        !meta.access[1].is_admin,
        "an added user is not an administrator"
    );

    assert_eq!(contents(&path, "bob", "Bob's own"), want);
    assert_eq!(contents(&path, LOGIN, PASSWORD), want);
    assert_sealed(&path, "bob", "Bob's own");

    // Each secret opens its own access only.
    assert!(matches!(
        extract::unlock(&meta, Some("bob"), PASSWORD),
        Err(Error::WrongPassword)
    ));
    // With two accesses, a login is needed, and either one can change the
    // archive.
    assert!(matches!(
        edit::add_files(&path, None, PASSWORD, &[input("x", 1)]),
        Err(Error::AmbiguousUser(_))
    ));
    edit::add_files(
        &path,
        Some("bob"),
        "Bob's own",
        &[input("from-bob.txt", 12)],
    )
    .expect("add");
    assert_eq!(contents(&path, LOGIN, PASSWORD).len(), 4);

    let err = edit::add_password_access(&path, Some(LOGIN), PASSWORD, "bob", "other");
    assert!(matches!(err, Err(Error::UserExists(n)) if n == "bob"));
}

/// The added access follows the derivation of the one that opened the
/// archive, and the key size of the archive.
#[test]
fn added_user_follows_the_archive() {
    let d = dir("add-user-pbkdf2");
    let path = d.join("a.zed");
    let opts = oxzed::create::Options {
        login: LOGIN.into(),
        key_size: oxzed::create::KeySize::Aes256,
        derivation: oxzed::crypto::HashFunc::Pbkdf2Sha512,
        ..Default::default()
    };
    oxzed::create::create_full(&path, PASSWORD, &[input("a.txt", 600)], &opts).expect("creation");
    edit::add_password_access(&path, None, PASSWORD, "bob", "pw").expect("add-user");
    edit::add_files(&path, Some("bob"), "pw", &[input("b.txt", 600)]).expect("add");

    let meta = oxzed::read_metadata(&path).expect("metadata");
    for access in &meta.access {
        let oxzed::meta::AccessKind::Password { hashfunc_code, .. } = &access.kind else {
            panic!("password access expected");
        };
        assert_eq!(*hashfunc_code, Some(43));
    }
    assert_eq!(contents(&path, "bob", "pw").len(), 2);
    assert_sealed(&path, LOGIN, PASSWORD);
}

fn run(args: &[&str], stdin: &str) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxzed"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting oxzed");
    let _ = child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes());
    child.wait_with_output().expect("oxzed exit")
}

/// The three commands, through the binary.
#[test]
fn commands_add_rm_add_user() {
    let d = dir("cli");
    let (path, _) = archive(&d);
    let archive = path.to_str().expect("path");
    let new = d.join("new.txt");
    std::fs::write(&new, b"added from the command line\n").expect("writing");
    let one = format!("{PASSWORD}\n");

    let out = run(
        &[
            "add",
            archive,
            new.to_str().expect("path"),
            "--password-stdin",
        ],
        &one,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("1 file added"));

    let out = run(&["rm", archive, "b.bin", "--password-stdin"], &one);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run(&["rm", archive, "b.bin", "--password-stdin"], &one);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no file named"));

    let two = format!("{PASSWORD}\nBob-Secret\n");
    let out = run(&["add-user", archive, "bob", "--password-stdin"], &two);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let got = contents(&path, "bob", "Bob-Secret");
    let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["a.txt", "c.bin", "new.txt"]);
    assert_eq!(got[2].1, b"added from the command line\n");
}

/// The same changes on an archive ZED! FREE 2026.3.6 wrote, with directories,
/// the auxiliary property set and its seal pair: all of it must survive.
#[test]
fn client_archive_survives_the_changes() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/zed2026-tree.zed");
    if !fixture.exists() {
        eprintln!("fixture missing, test skipped");
        return;
    }
    let d = dir("client");
    let path = d.join("tree.zed");
    std::fs::copy(&fixture, &path).expect("copy");
    let (login, password) = ("refuser", "ChangeMe!");

    let before = contents(&path, login, password);
    let aux = |p: &Path| -> Vec<(String, u64)> {
        let mut names = oxzed::cfb::Container::open(p)
            .expect("container")
            .stream_names();
        names.retain(|(n, _)| n == "CONTENTS" || n == "prop0005");
        names
    };
    let aux_before = aux(&path);
    assert_eq!(
        aux_before.len(),
        2,
        "the fixture carries the auxiliary property set"
    );

    let added = input("from-oxzed.bin", 5000);
    edit::add_files(&path, None, password, std::slice::from_ref(&added)).expect("add");
    let removed = edit::remove_files(
        &path,
        None,
        password,
        &["hello.txt".into(), "jeu/taille_512.bin".into()],
    )
    .expect("rm");
    assert_eq!(removed.len(), 2);
    assert!(matches!(
        edit::remove_files(&path, None, password, &["jeu".into()]),
        Err(Error::IsDirectory(_))
    ));
    edit::add_password_access(&path, None, password, "bob", "Bob-Secret-77").expect("add-user");

    let mut want: Vec<(String, Vec<u8>)> = before
        .into_iter()
        .filter(|(n, _)| n != "hello.txt" && n != "taille_512.bin")
        .collect();
    want.push((added.name, added.data));
    want.sort();
    assert_eq!(contents(&path, "bob", "Bob-Secret-77"), want);
    assert_eq!(aux(&path), aux_before);
    assert_sealed(&path, login, password);

    // Directories are still there, empty ones included.
    let meta = oxzed::read_metadata(&path).expect("metadata");
    assert_eq!(meta.entries.iter().filter(|e| e.is_dir).count(), 6);
    meta.hierarchy_order().expect("hierarchy");
}
