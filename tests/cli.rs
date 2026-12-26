//! The command-line binary itself, run as a user would.
//!
//! The library tests cannot see what `main.rs` does with what the library
//! returns: walking the hierarchy to print it, choosing where to write. Both
//! are places where a hostile archive did damage.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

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
    let mut out = tag.to_vec();
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
    out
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
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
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
