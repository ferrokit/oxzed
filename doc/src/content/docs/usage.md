---
title: Usage
description: Every oxzed command and option, from installing to inspecting, extracting and creating .zed archives.
---

New to oxzed? The [quickstart](/quickstart/) installs it and encrypts a first
file in four commands. This page is the reference.

## Installation

oxzed is built from source with Cargo. It needs a stable Rust toolchain,
installed with [rustup](https://rustup.rs); it is developed and tested with
Rust 1.98. It has no system dependency and needs no network access at run time.

```sh
cargo install --git https://github.com/AYDEV-FR/oxzed --locked
```

or, from a clone of the repository:

```sh
cargo install --path . --locked     # installs `oxzed` into ~/.cargo/bin
oxzed --version
```

`--locked` uses the exact dependency versions recorded in `Cargo.lock`.

To build without installing:

```sh
cargo build --release               # binary: target/release/oxzed
cargo run --release -- list archive.zed
```

## Commands

```
oxzed <COMMAND>

  list     Shows an archive's metadata, without a password
  extract  Decrypts an archive into a directory
  create   Creates an encrypted archive
```

| what | supported |
|---|---|
| password access, written by ZED! FREE 2025.1.14 or 2026.3.6 | read and written |
| archives with several password accesses | read, with `--login` |
| AES-128 and AES-256 | read and written |
| access by RSA certificate | listed, not usable to open the archive |
| adding a file or an access to an existing archive | no: an archive is written once |
| directories | read; `create` puts every file at the root |

`oxzed <command> --help` describes every option.

## Passwords

The password is never a command-line argument: the command line is visible
to other processes and kept in the shell history. It is either prompted for
interactively, or read from the first line of standard input with
`--password-stdin`:

```sh
oxzed extract archive.zed -o out/                       # prompts
pass show zed/archive | oxzed extract archive.zed -o out/ --password-stdin
```

Keys and passwords are wiped from memory once used.

## Inspect an archive

```sh
oxzed list archive.zed                 # metadata, no password needed
oxzed list archive.zed --with-names    # also decrypts the real file names
oxzed list archive.zed -v              # adds file identifiers and MS-CFB streams
```

| option | effect |
|---|---|
| `--with-names` | decrypts the real file names; requires the password |
| `-l`, `--login <LOGIN>` | access entry to use with `--with-names` |
| `--password-stdin` | reads the password from standard input |
| `-v`, `--verbose` | shows each entry's identifier and stream name, and lists the container's streams |

Without a password, `list` already shows the creating application, the
encryption mode and key size, the access entries, and the full hierarchy with
sizes and dates, under [half-anonymized names](/format/overview/#what-is-readable-without-a-secret)
such as `File1.txt`.

Example, on an archive with nested directories:

```
Archive
  original name       : (none)
  created with        : {00000014-A810-3CA8-8868-36F59DEFD14D}
  created on          : 2026-10-06 18:53:31Z
  encryption          : AES-CBC-CTS / AES-128 bits
  global IV           : 672ce9dcbfdaa45270e4950653694341

Access entries (1)
  password · oxidezed [admin]
      PKCS#12 SHA-256 derivation · PBE 100000 iter. (8-byte salt) · PBA 200000 iter. (8-byte salt)
      added on 2026-10-06 18:53:48Z

Content (5 entries: 2 files, 3 directories)

  New folder/
    New folder/
      accentue.txt                               24  2026-10-06 18:40:43Z
  dossier_vide/
  accentue.txt                               24  2026-10-06 18:40:43Z

Note: properties not documented by the 2017 specification: _seals
```

The final note flags any metadata property the 2017 specification does not
describe: a sign of a format addition.

## Extract

```sh
oxzed extract archive.zed -o out/            # writes the files into out/
oxzed extract archive.zed --dry-run          # decrypts everything, writes nothing
oxzed extract archive.zed -o out/ -l alice   # chooses the access entry
```

| option | effect |
|---|---|
| `-o`, `--output <DIR>` | destination directory, created if needed; default `.` |
| `-l`, `--login <LOGIN>` | access entry to use, when the archive has several |
| `--password-stdin` | reads the password from standard input |
| `--dry-run` | decrypts and checks everything without writing |
| `--overwrite` | replaces files that already exist in the destination |
| `--no-verify` | extracts a file even when its stored stream does not match its seal |

Every file carries a keyed [seal](/format/integrity/#a-pair-of-seals-per-file)
of its encrypted stream. Extraction checks it first and stops on a mismatch,
as the official client does: it means the archive was modified after its
creation by someone without the secret. `--no-verify` turns that into a
warning, for recovering what can be from a damaged archive.

Extraction recreates the directory hierarchy, refuses entry names that would
write outside the target directory, and checks every decrypted file against the
size recorded in the catalog. It stops rather than replace a file that already
exists, unless `--overwrite` is given.

## Create

:::caution[Young]
The official client opens archives produced by `create` without reporting an
alteration, and extracts their files byte for byte: the
[integrity seals](/format/integrity/), per-file ones included, are the ones it
would have written. This is checked against two versions of the free client,
2025.1.14 and 2026.3.6, and no other.
Keep another copy of anything that matters.
:::

```sh
oxzed create -o archive.zed report.pdf notes.txt -l me
oxzed create -o archive.zed data.bin --key-size 256
```

| option | effect |
|---|---|
| `-o`, `--output <PATH>` | archive to produce |
| `-l`, `--login <LOGIN>` | name of the password access entry; default `user` |
| `--key-size <128\|256>` | AES key size; default 128 |
| `--kdf <pkcs12-sha256\|pbkdf2-sha512>` | password derivation; the default, `pkcs12-sha256`, is what the 2025 client writes and the 2026 one still reads, `pbkdf2-sha512` is what the 2026 client writes |
| `--template <ARCHIVE>` | copies the auxiliary property set from one of your own archives, so that all six [seal digests](/format/integrity/) are emitted rather than four; not needed for the client to accept the archive |
| `--no-seal-stream` | omits the seal stream; the client then reports an alteration and opens the archive read-only |
| `--password-stdin` | reads the password from standard input |

Every file lands at the archive's root under its base name, so two files with
the same name are refused. The archive gets a single password access entry,
named after `--login`. When the password is typed rather than piped, it is
asked twice.

Archives larger than 1 MiB are sealed [in 1 MiB segments](/format/integrity/),
which reproduces what ZED! FREE 2026.3.6 writes; no 2025 client was at hand to
check it there.

The default, AES-128, is the only key size the free official client produces.
That client opens AES-256 archives written by oxzed and extracts their files,
but no AES-256 archive produced by an official client has been available for
comparison.

## Errors

Each failure has its own message, so that a wrong password is never confused
with a damaged archive:

| message | meaning |
|---|---|
| `wrong password` | the password verifier did not match |
| `no access entry for user "..." in this archive` | `--login` names an entry the archive does not have |
| `several password access entries (...); use --login` | the archive has several; choose one |
| `this file is not a valid MS-CFB container` | not a `.zed` archive |
| `metadata stream missing: not a .zed archive ...` | an MS-CFB file that is not a `.zed` archive |
| `unsupported value for ..., unknown format version` | a format variant this tool does not know |
| `dangerous file name in the archive ...` | an entry name that would escape the target directory |
| `orphan entry ...` / `cycle in the directory hierarchy` / `invalid entry identifier ...` | a malformed hierarchy |
| `... already exists; use --overwrite to replace it` | extraction would replace a file |
| `...: the stored stream does not match its seal ...` | the file's encrypted data was modified after the archive was created |
| `unsupported access method: this access entry uses an RSA key ...` | `--login` names a certificate access; use a password access of the same archive |
| `two entries are named "..." in the same directory` | a name used twice, in the archive or among the files given to `create` |
