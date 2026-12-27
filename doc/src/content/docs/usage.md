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
  add      Adds files to an existing archive
  rm       Removes files from an existing archive
  add-user Adds a password access to an existing archive
```

| what | supported |
|---|---|
| password access, written by ZED! FREE 2025.1.14 or 2026.3.6 | read and written |
| archives with several password accesses | read, with `--login` |
| AES-128 and AES-256 | read and written |
| access by RSA certificate | listed, not usable to open the archive |
| adding and removing files in an existing archive | yes, on archives of oxzed and of the client |
| adding a password access to an existing archive | yes; removing one, or changing a password, no |
| directories | read; `create` and `add` put every file at the root, and `rm` does not remove a directory |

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

## Modify an archive

Three commands change an archive that exists, whether oxzed or the official
client created it. Each takes the archive's password, and `--login` when it
has several accesses.

```sh
oxzed add archive.zed notes.txt photo.jpg     # adds files at the root
oxzed rm archive.zed notes.txt folder/old.txt # removes files
oxzed add-user archive.zed bob                # adds a password access
```

| command | option | effect |
|---|---|---|
| all three | `-l`, `--login <LOGIN>` | access entry to open the archive with, when it has several |
| all three | `--password-stdin` | reads the password from standard input |

- **`add`** puts each file at the archive's root under its base name. A name
  already used there is refused: nothing is replaced. To replace a file,
  `rm` it first.
- **`rm`** names each file by its path inside the archive, as
  `list --with-names` shows it. Directories are not removed. If one name
  matches nothing, nothing is removed.
- **`add-user`** asks for the archive's password, then for the new one, twice.
  With `--password-stdin` they are the first and second lines of standard
  input. The new access opens the same files; nothing is re-encrypted. It is
  an ordinary user, not an administrator, as the users the client adds, and it
  uses the password derivation of the access that opened the archive.

The archive is never patched in place. oxzed writes the new container beside
the original, recomputes its [seals](/format/integrity/), reopens it and
checks that every file still reads and every seal holds, and only then puts
it in the original's place. A failure at any step leaves the original
untouched.

Everything oxzed does not change is carried over byte for byte: the other
accesses, RSA ones included, and the client's watermark. A removed file's
encrypted data does not stay behind in the container.

:::note[Checked against the client]
ZED! FREE 2026.3.6 opens the result without an alteration warning and
extracts it byte for byte, after each of the three commands on an archive it
created itself, and after all three on an archive oxzed created; the added
user opens it there too. Not checked on 2025.1.14.
:::

The free edition of the client refuses to add a third access or a 201st
file. oxzed has no such limit, and that client opens an archive with three
accesses that oxzed wrote.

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
| `no file named "..." in this archive` | `rm` was given a path the archive does not hold |
| `"..." is a directory; only files can be removed` | `rm` was given a directory |
| `an access entry named "..." already exists in this archive` | `add-user` was given a login already in use |
| `this archive cannot be modified: ...` | it lacks the seals or the key needed to seal a change, or holds metadata oxzed would lose |
| `the modified archive failed its own check (...)` | the rewritten archive did not read back correctly; the original is untouched |
| `two entries are named "..." in the same directory` | a name used twice, in the archive or among the files given to `create` or `add` |
