//! The command-line binary itself, run as a user would.
//!
//! The library tests cannot see what `main.rs` does with what the library
//! returns: walking the hierarchy to print it, choosing where to write. Both
//! are places where a hostile archive did damage.

#![cfg(feature = "cli")]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

mod tamper;

const PASSWORD: &str = "ChangeMe!";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join("oxzed-cli").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temporary directory");
    d
}

/// Runs the binary, feeding the password on standard input.
fn oxzed(args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxzed"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting oxzed");
    // A command that fails early may exit before reading: ignore the pipe
    // closing under us.
    let _ = writeln!(child.stdin.take().expect("stdin"), "{PASSWORD}");
    child.wait_with_output().expect("oxzed exit")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn tlv(tag: [u8; 4], value: &[u8]) -> Vec<u8> {
    oxzed::tlv::field(oxzed::tlv::Tag(tag), value)
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Writes an archive with valid global properties and the given catalog.
///
/// It has no access entry: enough for `list`, which needs no password.
fn archive_with_catalog(path: &Path, catalog: &[u8]) {
    let mut props = Vec::new();
    props.extend(tlv([0x80, 0x27, 0x02, 0x00], &104u32.to_be_bytes()));
    props.extend(tlv([0x80, 0x26, 0x02, 0x00], &16u32.to_be_bytes()));
    props.extend(tlv([0x80, 0x28, 0x05, 0x00], &[0u8; 16]));
    let ctlfile = tlv([0x80, 0x11, 0x06, 0x00], &props);

    let blob = oxzed::meta::obfuscate_ctlfile(&ctlfile).expect("obfuscation");
    let metadata = oxzed::oleps::build(&blob, catalog).expect("metadata");

    let mut out = cfb::create(path).expect("CFB creation");
    out.create_stream(oxzed::cfb::METADATA_STREAM)
        .expect("stream")
        .write_all(&metadata)
        .expect("writing");
    out.flush().expect("flush");
}

#[test]
fn list_survives_a_directory_that_is_its_own_child() {
    let d = dir("self-child");
    let archive = d.join("hostile.zed");
    // One directory entry with neither `file_id` nor `parent_id`.
    let entry = tlv([0x80, 0x32, 0x01, 0x00], &[1]);
    archive_with_catalog(&archive, &tlv([0x80, 0x11, 0x06, 0x00], &entry));

    let out = oxzed(&["list", archive.to_str().unwrap()]);
    // A stack overflow kills the process with a signal: no exit code at all.
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected a clean error, got {:?}\n{}",
        out.status,
        text(&out.stderr)
    );
    assert!(
        text(&out.stderr).contains("invalid entry identifier"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn list_does_not_print_control_characters() {
    let d = dir("escape");
    let archive = d.join("escape.zed");
    let mut entry = Vec::new();
    entry.extend(tlv([0x80, 0x30, 0x05, 0x00], &[7u8; 16]));
    entry.extend(tlv([0x00, 0x37, 0x05, 0x00], &[0u8; 16]));
    // A half-anonymized name carrying an escape sequence: readable without
    // any password, so anyone can plant one.
    entry.extend(tlv(
        [0x80, 0x31, 0x04, 0x00],
        &utf16("File1\u{1b}[2Jgone.txt"),
    ));
    archive_with_catalog(&archive, &tlv([0x80, 0x11, 0x06, 0x00], &entry));

    let out = oxzed(&["list", archive.to_str().unwrap()]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        !out.stdout.contains(&0x1b),
        "an escape character reached the terminal"
    );
    assert!(text(&out.stdout).contains("gone.txt"));
}

#[test]
fn extract_does_not_overwrite_unless_asked() {
    let d = dir("overwrite");
    let source = d.join("note.txt");
    std::fs::write(&source, b"from the archive").expect("writing");
    let archive = d.join("a.zed");
    let out_dir = d.join("out");

    let created = oxzed(&[
        "create",
        "-o",
        archive.to_str().unwrap(),
        source.to_str().unwrap(),
        "--password-stdin",
    ]);
    assert!(created.status.success(), "{}", text(&created.stderr));

    std::fs::create_dir_all(&out_dir).expect("directory");
    let target = out_dir.join("note.txt");
    std::fs::write(&target, b"precious").expect("writing");

    let extract = |extra: &[&str]| {
        let mut args = vec![
            "extract",
            archive.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--password-stdin",
        ];
        args.extend_from_slice(extra);
        oxzed(&args)
    };

    let refused = extract(&[]);
    assert!(!refused.status.success(), "an existing file was replaced");
    assert!(
        text(&refused.stderr).contains("already exists"),
        "{}",
        text(&refused.stderr)
    );
    assert_eq!(std::fs::read(&target).expect("reading"), b"precious");

    let forced = extract(&["--overwrite"]);
    assert!(forced.status.success(), "{}", text(&forced.stderr));
    assert_eq!(
        std::fs::read(&target).expect("reading"),
        b"from the archive"
    );
}

#[test]
fn create_refuses_two_files_with_the_same_name() {
    let d = dir("duplicates");
    for sub in ["a", "b"] {
        std::fs::create_dir_all(d.join(sub)).expect("directory");
        std::fs::write(d.join(sub).join("x.txt"), sub).expect("writing");
    }
    let archive = d.join("dup.zed");

    let out = oxzed(&[
        "create",
        "-o",
        archive.to_str().unwrap(),
        d.join("a/x.txt").to_str().unwrap(),
        d.join("b/x.txt").to_str().unwrap(),
        "--password-stdin",
    ]);
    assert!(!out.status.success(), "duplicate names were accepted");
    assert!(
        text(&out.stderr).contains("same directory"),
        "{}",
        text(&out.stderr)
    );
    assert!(!archive.exists(), "a refused creation left a file behind");
}

/// Position of `needle` in `hay`, which must hold it exactly once.
fn locate(hay: &[u8], needle: &[u8]) -> usize {
    let hits: Vec<usize> = hay
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(hits.len(), 1, "expected one occurrence");
    hits[0]
}

/// An archive made by the binary, with one file, and that file's entry.
fn sealed_archive(d: &Path) -> (PathBuf, Vec<u8>, Vec<u8>) {
    let input = d.join("note.txt");
    // Incompressible enough to span several 512-byte blocks once stored.
    let content: Vec<u8> = (0..4000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    std::fs::write(&input, &content).expect("input");
    let archive = d.join("sealed.zed");
    let out = oxzed(&[
        "create",
        "-o",
        archive.to_str().unwrap(),
        "-l",
        "tester",
        "--password-stdin",
        input.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let raw = std::fs::read(&archive).expect("archive");
    (archive, raw, content)
}

#[test]
fn extract_refuses_a_stream_modified_after_creation() {
    let d = dir("tampered-stream");
    let (archive, mut raw, _) = sealed_archive(&d);

    let meta = oxzed::read_metadata(&archive).expect("metadata");
    let mut container = oxzed::cfb::Container::open(&archive).expect("container");
    let stored = oxzed::extract::file_stream(&mut container, &meta.entries[0]).expect("stream");
    drop(container);

    // One bit of the ciphertext, in its second block.
    let at = locate(&raw, &stored[600..640]);
    raw[at] ^= 0x01;
    std::fs::write(&archive, &raw).expect("rewrite");

    let dest = d.join("out");
    let out = oxzed(&[
        "extract",
        archive.to_str().unwrap(),
        "-o",
        dest.to_str().unwrap(),
        "--password-stdin",
    ]);
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("does not match its seal"),
        "{}",
        text(&out.stderr)
    );
    assert!(!dest.join("note.txt").exists(), "nothing must be written");
}

#[test]
fn no_verify_extracts_despite_a_wrong_seal() {
    let d = dir("tampered-seal");
    let (archive, mut raw, content) = sealed_archive(&d);

    let meta = oxzed::read_metadata(&archive).expect("metadata");
    let seal = meta.entries[0].stream_seal.clone().expect("stream seal");
    let at = locate(&raw, &seal);
    raw[at] ^= 0x01;
    std::fs::write(&archive, &raw).expect("rewrite");

    let refused = oxzed(&[
        "extract",
        archive.to_str().unwrap(),
        "-o",
        d.join("refused").to_str().unwrap(),
        "--password-stdin",
    ]);
    assert!(!refused.status.success());

    let dest = d.join("out");
    let out = oxzed(&[
        "extract",
        archive.to_str().unwrap(),
        "-o",
        dest.to_str().unwrap(),
        "--password-stdin",
        "--no-verify",
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("warning"));
    assert_eq!(
        std::fs::read(dest.join("note.txt")).expect("output"),
        content
    );
}

/// Runs the binary with the given standard input, byte for byte.
fn oxzed_with(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxzed"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("starting oxzed");
    let _ = child.stdin.take().expect("stdin").write_all(stdin);
    child.wait_with_output().expect("oxzed exit")
}

/// `create -o` given a file that exists, one of its own inputs included,
/// leaves it alone unless told otherwise.
#[test]
fn create_does_not_overwrite_unless_asked() {
    let d = dir("create-overwrite");
    let precious = d.join("precious.txt");
    std::fs::write(&precious, b"PRECIOUS").expect("writing");
    let p = precious.to_str().expect("path");

    let out = oxzed(&["create", "-o", p, p, "--password-stdin"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("cannot also be the archive"));
    assert_eq!(std::fs::read(&precious).expect("reading"), b"PRECIOUS");

    let archive = d.join("a.zed");
    let a = archive.to_str().expect("path");
    assert!(oxzed(&["create", "-o", a, p, "--password-stdin"])
        .status
        .success());
    assert!(!oxzed(&["create", "-o", a, p, "--password-stdin"])
        .status
        .success());
    let out = oxzed(&["create", "-o", a, p, "--overwrite", "--password-stdin"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
}

/// A pipeline that printed nothing, or an empty line, must not become the
/// password of a new archive or of a new access.
#[test]
fn an_empty_or_missing_password_is_never_set() {
    let d = dir("empty-password");
    let file = d.join("f.txt");
    std::fs::write(&file, b"x").expect("writing");
    let f = file.to_str().expect("path");
    let archive = d.join("a.zed");
    let a = archive.to_str().expect("path");

    let out = oxzed_with(&["create", "-o", a, f, "--password-stdin"], b"");
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("no password on standard input"));
    let out = oxzed_with(&["create", "-o", a, f, "--password-stdin"], b"\n");
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("an empty password is refused"));
    assert!(!archive.exists());

    assert!(oxzed(&["create", "-o", a, f, "--password-stdin"])
        .status
        .success());
    let before = std::fs::read(&archive).expect("reading");
    let one = format!("{PASSWORD}\n");
    let two_empty = format!("{PASSWORD}\n\n");
    for stdin in [one.as_bytes(), two_empty.as_bytes(), PASSWORD.as_bytes()] {
        for args in [
            vec!["add-user", a, "bob", "--password-stdin"],
            vec!["passwd", a, "--password-stdin"],
        ] {
            let out = oxzed_with(&args, stdin);
            assert!(!out.status.success(), "{args:?} with {stdin:?}");
        }
    }
    assert_eq!(std::fs::read(&archive).expect("reading"), before);
}

/// What `extract` would refuse to write, `create` and `add` refuse to store;
/// a directory, and the archive itself, are refused by name.
#[test]
fn create_and_add_refuse_what_cannot_be_extracted() {
    let d = dir("unusable-names");
    let good = d.join("good.txt");
    std::fs::write(&good, b"x").expect("writing");
    // A name only Unix lets a file have: the separator of another system.
    let bad = d.join("back\\slash.txt");
    if cfg!(unix) {
        std::fs::write(&bad, b"x").expect("writing");
    }
    let sub = d.join("sub");
    std::fs::create_dir(&sub).expect("directory");
    let archive = d.join("a.zed");
    let (a, g, b, s) = (
        archive.to_str().expect("path"),
        good.to_str().expect("path"),
        bad.to_str().expect("path"),
        sub.to_str().expect("path"),
    );

    if cfg!(unix) {
        let out = oxzed(&["create", "-o", a, b, "--password-stdin"]);
        assert!(text(&out.stderr).contains("cannot be stored in an archive"));
    }
    let out = oxzed(&["create", "-o", a, s, "--password-stdin"]);
    assert!(text(&out.stderr).contains("is a directory"));
    let out = oxzed(&["create", "-o", a, "-l", "", g, "--password-stdin"]);
    assert!(text(&out.stderr).contains("invalid login"));
    assert!(!archive.exists());

    assert!(oxzed(&["create", "-o", a, g, "--password-stdin"])
        .status
        .success());
    let before = std::fs::read(&archive).expect("reading");
    if cfg!(unix) {
        let out = oxzed(&["add", a, b, "--password-stdin"]);
        assert!(text(&out.stderr).contains("cannot be stored in an archive"));
    }
    let out = oxzed(&["add", a, a, "--password-stdin"]);
    assert!(text(&out.stderr).contains("cannot be added to itself"));
    let out = oxzed(&["add-user", a, "bad\u{1b}login", "--password-stdin"]);
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&archive).expect("reading"), before);
}

/// A conflict on the third file is found before the first one is written.
#[test]
fn extract_checks_every_destination_first() {
    let d = dir("extract-precheck");
    let mut paths = Vec::new();
    for name in ["a.txt", "b.txt", "c.txt"] {
        let p = d.join(name);
        std::fs::write(&p, name.as_bytes()).expect("writing");
        paths.push(p);
    }
    let archive = d.join("a.zed");
    let a = archive.to_str().expect("path");
    let mut args = vec!["create", "-o", a, "--password-stdin"];
    args.extend(paths.iter().map(|p| p.to_str().expect("path")));
    assert!(oxzed(&args).status.success());

    let out_dir = d.join("out");
    std::fs::create_dir(&out_dir).expect("directory");
    std::fs::write(out_dir.join("c.txt"), b"mine").expect("writing");
    let o = out_dir.to_str().expect("path");
    let out = oxzed(&["extract", a, "-o", o, "--password-stdin"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("nothing was written"));
    assert!(!out_dir.join("a.txt").exists());
    assert_eq!(
        std::fs::read(out_dir.join("c.txt")).expect("reading"),
        b"mine"
    );
}

/// A byte changed anywhere in the container is reported, as the client's
/// alteration warning does, even where no file's own seal is touched.
#[test]
fn extract_warns_when_the_container_was_altered() {
    let d = dir("container-warning");
    let (archive, _, _) = sealed_archive(&d);
    let a = archive.to_str().expect("path");
    let out_dir = d.join("out");

    let out = oxzed(&[
        "extract",
        a,
        "-o",
        out_dir.to_str().expect("path"),
        "--dry-run",
        "--password-stdin",
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        !text(&out.stderr).contains("warning"),
        "an intact archive is silent"
    );

    // The last byte of the file lies in a sector no stream covers.
    let mut bytes = std::fs::read(&archive).expect("reading");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    std::fs::write(&archive, &bytes).expect("writing");
    let out = oxzed(&[
        "extract",
        a,
        "-o",
        out_dir.to_str().expect("path"),
        "--dry-run",
        "--password-stdin",
    ]);
    assert!(
        text(&out.stderr).contains("modified after it was last sealed"),
        "{}",
        text(&out.stderr)
    );
}

/// An archive whose seal key was removed has nothing left to check: that is
/// refused, not taken for an archive in order.
#[test]
fn extract_refuses_an_archive_without_its_seal_key_unless_asked() {
    let d = dir("no-seal-key");
    let (archive, _, content) = sealed_archive(&d);
    tamper::rewrite_ctlfile(&archive, |ctlfile| {
        ctlfile.fields.retain(|f| f.tag != tamper::SEAL_KEY_BLOCK);
    });
    let a = archive.to_str().expect("path");
    let dest = d.join("out");
    let o = dest.to_str().expect("path");

    for dry_run in [&["--dry-run"][..], &[]] {
        let mut args = vec!["extract", a, "-o", o, "--password-stdin"];
        args.extend(dry_run);
        let out = oxzed(&args);
        assert!(!out.status.success(), "{}", text(&out.stdout));
        assert!(
            text(&out.stderr).contains("no seal key"),
            "{}",
            text(&out.stderr)
        );
        assert!(!dest.exists(), "nothing must be written");
    }
    // The option that extracts altered files does not stand for this one.
    let out = oxzed(&["extract", a, "-o", o, "--password-stdin", "--no-verify"]);
    assert!(!out.status.success(), "{}", text(&out.stdout));
    assert!(!dest.exists(), "nothing must be written");

    let out = oxzed(&[
        "extract",
        a,
        "-o",
        o,
        "--password-stdin",
        "--allow-unsealed",
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("warning: the archive has no seal key"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(std::fs::read(dest.join("note.txt")).expect("file"), content);
}

/// An access that lost a field makes a damaged archive, which `list` says
/// without asking for a password, as the official client does.
#[test]
fn list_refuses_an_archive_whose_access_lost_a_field() {
    let d = dir("access-field");
    let (archive, _, _) = sealed_archive(&d);
    tamper::rewrite_ctlfile(&archive, |ctlfile| {
        tamper::drop_from_accesses(ctlfile, tamper::PBE_SALT);
    });

    let out = oxzed(&["list", archive.to_str().expect("path")]);
    assert!(!out.status.success(), "{}", text(&out.stdout));
    assert!(
        text(&out.stderr).contains("damaged archive: an access has no pbe_salt"),
        "{}",
        text(&out.stderr)
    );
}

/// A modification follows a symbolic link, keeps a read-only archive as it
/// is, and leaves nothing behind.
#[cfg(unix)]
#[test]
fn modifications_respect_links_and_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let d = dir("links-permissions");
    let file = d.join("f.txt");
    std::fs::write(&file, b"x").expect("writing");
    let other = d.join("g.txt");
    std::fs::write(&other, b"y").expect("writing");
    let archive = d.join("a.zed");
    let (a, f, g) = (
        archive.to_str().expect("path"),
        file.to_str().expect("path"),
        other.to_str().expect("path"),
    );
    assert!(oxzed(&["create", "-o", a, f, "--password-stdin"])
        .status
        .success());
    std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    let link = d.join("link.zed");
    std::os::unix::fs::symlink(&archive, &link).expect("symlink");
    let out = oxzed(&["add", link.to_str().expect("path"), g, "--password-stdin"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(link
        .symlink_metadata()
        .expect("metadata")
        .file_type()
        .is_symlink());
    assert_eq!(
        oxzed::read_metadata(&archive)
            .expect("metadata")
            .entries
            .len(),
        2
    );
    let mode = std::fs::metadata(&archive)
        .expect("metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o400)).expect("chmod");
    let before = std::fs::read(&archive).expect("reading");
    let out = oxzed(&["rm", a, "g.txt", "--password-stdin"]);
    assert!(text(&out.stderr).contains("read-only"));
    assert_eq!(std::fs::read(&archive).expect("reading"), before);

    let left = std::fs::read_dir(&d).expect("listing").count();
    assert_eq!(
        left, 4,
        "f.txt, g.txt, a.zed, link.zed and no temporary file"
    );
}

/// A file keeps its date through the archive: `create` records it, as the
/// client does, and `extract` restores it.
#[test]
fn file_dates_survive_the_round_trip() {
    let d = dir("dates");
    let file = d.join("old.txt");
    std::fs::write(&file, b"old").expect("writing");
    let then = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_551_675_967);
    std::fs::File::options()
        .write(true)
        .open(&file)
        .and_then(|f| f.set_modified(then))
        .expect("dating the file");
    let archive = d.join("a.zed");
    let a = archive.to_str().expect("path");

    let out = oxzed(&[
        "create",
        "-q",
        "-o",
        a,
        file.to_str().expect("path"),
        "--password-stdin",
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).is_empty(), "--quiet prints no reminder");
    let meta = oxzed::read_metadata(&archive).expect("metadata");
    assert_eq!(meta.entries[0].last_write, Some(1_551_675_967));
    assert!(text(&oxzed(&["list", a]).stdout).contains("2019-03-04 05:06:07Z"));

    let out_dir = d.join("out");
    let out = oxzed(&[
        "extract",
        a,
        "-o",
        out_dir.to_str().expect("path"),
        "--password-stdin",
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let restored = std::fs::metadata(out_dir.join("old.txt"))
        .and_then(|m| m.modified())
        .expect("date");
    assert_eq!(restored, then);
}

/// While one change is under way a second one is refused, and what a killed
/// run left behind is cleared by the next.
#[cfg(target_os = "linux")]
#[test]
fn modifications_do_not_overlap_and_clean_up() {
    let d = dir("lock");
    let file = d.join("f.txt");
    std::fs::write(&file, b"x").expect("writing");
    let other = d.join("g.txt");
    std::fs::write(&other, b"y").expect("writing");
    let archive = d.join("a.zed");
    let (a, f, g) = (
        archive.to_str().expect("path"),
        file.to_str().expect("path"),
        other.to_str().expect("path"),
    );
    assert!(oxzed(&["create", "-o", a, f, "--password-stdin"])
        .status
        .success());

    let before = std::fs::read(&archive).expect("reading");
    let held = std::fs::File::open(&archive).expect("opening");
    held.lock().expect("locking");
    let out = oxzed(&["add", a, g, "--password-stdin"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("being modified by another process"));
    assert_eq!(std::fs::read(&archive).expect("reading"), before);
    drop(held);

    // No process has this identifier: the file is a leftover. The one named
    // after this very process is not.
    let stale = d.join("a.zed.oxzed-4194999.tmp");
    std::fs::write(&stale, b"left by a killed run").expect("writing");
    let alive = d.join(format!("a.zed.oxzed-{}.tmp", std::process::id()));
    std::fs::write(&alive, b"in use").expect("writing");
    let out = oxzed(&["add", a, g, "--password-stdin"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(!stale.exists());
    assert!(alive.exists());
}

/// A reader that goes away, as `head` does, must not make oxzed panic, nor
/// turn a completed command into a failure; an output that cannot be
/// written at all is an error, said plainly.
#[cfg(target_os = "linux")]
#[test]
fn a_closed_or_full_output_does_not_panic() {
    let d = dir("closed-output");
    let file = d.join("f.txt");
    std::fs::write(&file, b"x").expect("writing");
    let archive = d.join("a.zed");
    let a = archive.to_str().expect("path");
    assert!(oxzed(&[
        "create",
        "-o",
        a,
        file.to_str().expect("path"),
        "--password-stdin"
    ])
    .status
    .success());

    // The key derivation takes long enough for `true` to be gone before
    // the first line is printed.
    let script = format!(
        "printf '%s\\n' '{PASSWORD}' | '{}' list '{a}' --with-names --password-stdin | true; \
         exit ${{PIPESTATUS[0]}}",
        env!("CARGO_BIN_EXE_oxzed")
    );
    let out = Command::new("bash")
        .args(["-c", &script])
        .output()
        .expect("bash");
    assert!(
        !text(&out.stderr).contains("panicked"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));

    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full");
    let out = Command::new(env!("CARGO_BIN_EXE_oxzed"))
        .args(["list", a])
        .stdout(full)
        .stderr(Stdio::piped())
        .output()
        .expect("oxzed");
    assert!(!text(&out.stderr).contains("panicked"));
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("its output could not be written"));
}

/// `--overwrite` does not let `create` replace one of its own inputs, nor
/// `extract` write through a symbolic link left in the destination.
#[cfg(unix)]
#[test]
fn overwrite_stays_within_bounds() {
    let d = dir("overwrite-bounds");
    let file = d.join("f.txt");
    std::fs::write(&file, b"content").expect("writing");
    let f = file.to_str().expect("path");

    let out = oxzed(&["create", "-o", f, f, "--overwrite", "--password-stdin"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("cannot also be the archive"));
    assert_eq!(std::fs::read(&file).expect("reading"), b"content");

    let archive = d.join("a.zed");
    let a = archive.to_str().expect("path");
    assert!(oxzed(&["create", "-o", a, f, "--password-stdin"])
        .status
        .success());
    let outside = d.join("outside.txt");
    std::fs::write(&outside, b"mine").expect("writing");
    let out_dir = d.join("out");
    std::fs::create_dir(&out_dir).expect("directory");
    std::os::unix::fs::symlink(&outside, out_dir.join("f.txt")).expect("symlink");

    let o = out_dir.to_str().expect("path");
    let out = oxzed(&["extract", a, "-o", o, "--overwrite", "--password-stdin"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(std::fs::read(&outside).expect("reading"), b"mine");
    assert_eq!(
        std::fs::read(out_dir.join("f.txt")).expect("reading"),
        b"content"
    );
}

/// A wrong current password is refused as soon as it is given: `passwd` and
/// `add-user` do not ask for the new one first.
#[test]
fn the_current_password_is_checked_before_a_new_one_is_asked() {
    let d = dir("password-first");
    let file = d.join("f.txt");
    std::fs::write(&file, b"x").expect("writing");
    let archive = d.join("a.zed");
    let a = archive.to_str().expect("path");
    assert!(oxzed(&[
        "create",
        "-o",
        a,
        file.to_str().expect("path"),
        "--password-stdin"
    ])
    .status
    .success());
    let before = std::fs::read(&archive).expect("reading");

    // Only the wrong password is supplied: reaching for a second line would
    // fail with "no password on standard input" instead.
    for args in [
        vec!["add-user", a, "bob", "--password-stdin"],
        vec!["passwd", a, "--password-stdin"],
    ] {
        let out = oxzed_with(&args, b"not-the-password\n");
        assert!(!out.status.success(), "{args:?}");
        let err = text(&out.stderr);
        assert!(err.contains("wrong password"), "{args:?}: {err}");
        assert!(!err.contains("standard input"), "{args:?}: {err}");
    }
    assert_eq!(std::fs::read(&archive).expect("reading"), before);

    // The option that wrote an archive the client flags is gone.
    let out = oxzed(&["create", "-o", a, "--overwrite", "--no-seal-stream", "x"]);
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&archive).expect("reading"), before);
}

/// `oxzed` alone shows the padlock above the commands, without colour
/// codes when its output is not a terminal, and stays a usage error.
#[test]
fn the_bare_command_shows_the_padlock_and_the_commands() {
    let out = oxzed(&[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = text(&out.stderr);
    assert!(err.contains(".-^-^-^-."), "{err}");
    assert!(err.contains(concat!("oxzed ", env!("CARGO_PKG_VERSION"))));
    assert!(err.contains("Usage: oxzed <COMMAND>"), "{err}");
    assert!(!err.contains('\x1b'), "{err}");

    // Asking for help is not the bare command: no padlock there.
    let out = oxzed(&["--help"]);
    assert!(out.status.success());
    assert!(!text(&out.stdout).contains(".-^-^-^-."));
}
