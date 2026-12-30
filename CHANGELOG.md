# Changelog

All notable changes to oxzed are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html): the
command line and the public interface of the library are what a version
number speaks for.

## 1.1.0 - 2026-12-30

A security release: it corrects two flaws that let an archive modified
without a password pass for an intact one, described in advisory
[GHSA-rqgx-54m5-gr7r](https://github.com/ferrokit/oxzed/security/advisories/GHSA-rqgx-54m5-gr7r).
Every user of 1.0.0 should upgrade.

Three things behave differently from 1.0.0:

- `extract` refuses an archive that has no seal key, which includes the
  archives of the 2017 format, unless `--allow-unsealed` is given;
- the commands that modify an archive refuse one whose seals do not hold;
- `create` leaves the "created with" field out.

### Security

- An archive whose seal key was removed is no longer taken for one that has
  nothing to check. The key sits in `_ctlfile`, which no password protects:
  anyone could remove it, then modify the archive, and `extract` printed
  nothing while the library answered `Verdict::Absent`. The missing key is
  now a defect, `Defect::NoSealKey`; `Unlocked::read` and `read_contents`
  refuse such an archive with `Error::NoSealKey`, and `extract` refuses it
  unless the new `--allow-unsealed` is given, which reads an archive of the
  2017 format with a warning. `Unlocked::read_unverified` still reads it.
- `add`, `rm`, `add-user`, `rm-user` and `passwd` check the seals of the
  archive before they change it. They used to read it unchecked and write it
  back with fresh seals, so that a catalog or a `_ctlfile` altered by someone
  without the password came out valid, for oxzed and for the official client
  alike. The functions of `oxzed::edit` now fail with `Error::Altered` when
  the archive is not as its last writer sealed it, and with
  `Error::SealMismatch` when a file's stream does not match its seal, without
  touching the file. An archive without a seal stream, which they used to
  modify, is refused too.
- An access that lost one of its fields makes a damaged archive, refused when
  it is opened: `list` used to show it as if the field were empty, and the
  error only came at extraction, after the password. The official client
  refuses such an archive before it asks for one.

### Fixed

- A byte changed in the filler of the seal stream is reported as
  `Defect::RootDigest`, not as a missing seal stream.

### Changed

- `create` no longer writes the "created with" field, which the format makes
  optional. It used to carry the identifier of ZED! FREE 2025.1.14, and the
  official client therefore named that product as the creator of an archive
  it had not written. The client now shows "Not available" there, and opens
  the archive as before.

### Added

- `create --created-with <TEXT>`, and `Options::created_with` in the library,
  to write the field.
- `list` prints, after the identifier, the name the official client shows for
  it; `oxzed::meta::application_name` gives that reading.

## 1.0.0 - 2026-12-29

The first release.

### The command-line tool

- `list` shows an archive's metadata without a password, and its real file
  names with one.
- `extract` decrypts an archive into a directory, checking every file against
  its seal as the official client does.
- `create` writes an archive the official client opens without a warning, in
  AES-128 or AES-256, with either of the two password derivations the client
  writes.
- `add`, `rm`, `add-user`, `rm-user` and `passwd` modify an existing archive,
  written by oxzed or by the official client.

### The library

- `oxzed::Archive` opens an archive, unlocks it with a password and reads its
  files, with the same checks as the tool.
- `oxzed::create` and `oxzed::edit` write and modify archives.
- The format's layers are public modules: container, metadata, encryption,
  integrity seals. They follow what is known of the format and can gain
  fields or parameters in a minor version; `Archive`, `create`, `edit` and
  `Error` are the interface the version number speaks for.
- The `cli` feature, on by default, builds the tool; the library alone needs
  none of its dependencies.

### Distribution

- The crate is on crates.io: `cargo install oxzed` for the tool,
  `oxzed = "1"` for the library.
- Pre-built binaries for Linux (x86-64 and ARM 64, statically linked), macOS
  (Apple silicon and Intel) and Windows.
- Two container images on ghcr.io, for x86-64 and ARM 64:
  `ghcr.io/ferrokit/oxzed`, the binary alone, and the `-alpine` tags, with a
  shell for CI jobs.
- Every archive and every image has a signed build provenance and a signed
  SBOM, checked with `gh attestation verify`.
- The test suite runs on Linux, macOS and Windows.

### Compatibility

- Checked against ZED! FREE 2025.1.14 and 2026.3.6. The commands that modify
  an archive, archives above 1 MiB, the PBKDF2 derivation and extraction by
  the client were checked on 2026.3.6 only.
- Access by RSA certificate is listed and cannot open an archive.
- Directories are read and extracted; they are not created.
