---
title: Usage
description: Every oxzed command and option, from installing to inspecting, extracting and creating .zed archives.
---

New to oxzed? The [quickstart](/quickstart/) installs it, encrypts a first
file and decrypts it. This page is the reference.

The words used here: an **archive** is the `.zed` file, which the client
calls a container; an **access**, or access entry, is what opens it, a login
with a password or a certificate. The quickstart says *account* for a
password access. A **login** is a label stored in clear in the archive,
case-sensitive, visible to anyone who holds the file.

## Installation

oxzed comes as a pre-built binary for Linux, macOS and Windows, as a crate
built with `cargo install oxzed --locked`, and as a container image:
[Installation](/install/) has each of them. Once installed, oxzed has no
system dependency and needs no network access.

To build from a clone of the repository without installing:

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
  rm-user  Removes an access from an existing archive
  passwd   Changes the password of an access
```

| what | supported |
|---|---|
| password access, written by ZED! FREE 2025.1.14 or 2026.3.6 | read and written |
| archives with several password accesses | read and written: `add-user` adds one, `--login` chooses one |
| AES-128 and AES-256 | read and written |
| access by RSA certificate | listed, not usable to open the archive |
| adding and removing files in an existing archive | yes, on archives of oxzed and of the client |
| adding and removing an access, changing a password | yes; the archive key itself is never renewed |
| directories | read; `create` and `add` put every file at the root, and `rm` does not remove a directory |

`oxzed <command> --help` describes every option.

## Passwords

The password is never a command-line argument: the command line is visible
to other processes and kept in the shell history. It is either prompted for
interactively, or read from standard input with `--password-stdin`, one
line per password the command asks for, in the order of its prompts:

```sh
oxzed extract archive.zed -o out/                       # prompts
pass show zed/archive | oxzed extract archive.zed -o out/ --password-stdin
printf '%s\n%s\n' "$ARCHIVE_PW" "$BOB_PW" | oxzed add-user archive.zed bob --password-stdin
printf '%s\n%s\n' "$OLD_PW" "$NEW_PW" | oxzed passwd archive.zed --password-stdin
```

Without a terminal and without `--password-stdin`, the command fails rather
than wait. A password is taken as typed, leading and trailing spaces
included; only the end of line is dropped.

When a password is **set**, by `create`, `add-user` or `passwd`, it is asked
twice at the prompt, and an empty one is refused. With `--password-stdin`, a
missing line is an error, never an empty password: a pipeline that printed
nothing cannot produce an unprotected archive.

## Output and exit status

Results go to standard output, warnings and errors to standard error. The
exit status is `0` on success, `1` when the command failed, `2` when the
command line itself is wrong (that one is printed as `error:`, with the
usage). Any other error is printed as `Error:`, often followed by
`Caused by:` and the reason; the reasons are listed [below](#errors).

Run alone, `oxzed` prints a padlock, its version and the list of commands on
standard error, and exits with status `2`. `oxzed --help` prints that list on
standard output and exits with `0`; for a command, `-h` gives a
shorter text than `--help`.

Output cut short by its reader, as in `oxzed list archive.zed | head`, is not
an error: the command carries on and what it was doing is completed.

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
  created with        : {00000014-A810-3CA8-8868-36F59DEFD14D} (ZEDFREE 2025.1)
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
```

What the less obvious lines mean:

| line | meaning |
|---|---|
| `original name` | the name the archive was created under; the current client writes `(none)` |
| `created with` | the identifier of the application that created the archive, followed by the name the official client shows for it in its Properties window when it knows it; `(not recorded)` on an archive without one, which is what oxzed writes unless `create` is given `--created-with`. The [format page](/format/tlv/#the-application-identifier) lists the identifiers |
| `global IV` | a random value of the archive, from which each file's own [IV](/format/encryption/) is derived; not a secret |
| `[admin]` | the account the archive was created with. An account added later does not carry it |
| `[mandatory]` | an account the archive's policy forbids removing |
| `PKCS#12 SHA-256 derivation`, or `PBKDF2 HMAC-SHA-512` | how the key is [derived from the password](/format/access/) |
| `PBE … iter.` | iterations of the derivation that yields the key protecting the archive key |
| `PBA … iter.` | iterations of the one that yields the value a password is checked against |
| `File1.txt` | a half-anonymized name, numbered per extension; shown instead of the real name without `--with-names` |

If the archive holds a metadata property oxzed does not know, a final note
names it: a sign of a format addition, and such an archive is not modified.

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
| `--allow-unsealed` | extracts an archive that has no seal key, with a warning |

Every file carries a keyed [seal](/format/integrity/#a-pair-of-seals-per-file)
of its encrypted stream. Extraction checks it before decrypting each file and
stops at the first mismatch, as the official client does: the files before
it in the archive are already written, the others are not. A mismatch means
the archive was modified after its creation by someone without the secret. `--no-verify` turns that into a
warning; what was damaged may then fail to decrypt or decompress all the same.

The archive as a whole is checked too, as the client does when it opens one:
if the file is not as its last writer sealed it, `extract`
prints a warning and goes on, since each file's own seal says whether that
file can be trusted. The client would open such an archive read-only. A
seal stream that was removed is reported like one that does not match. One
thing escapes this check by construction: the few bytes where the seal
stream stores its own digest. After such a warning, the files extracted are
not vouched for: a file whose own seal was removed from the catalog is
extracted like one that never had any.

An archive that has **no seal key** is refused before anything is written.
The key of the seals is stored in a part of the archive that no password
protects: anyone can remove it, and none of the checks above can then be
made. Such an archive is either one of the 2017 format, older than the seals,
or one that was stripped of its key so that a change would go unnoticed, and
nothing in the file tells the two apart. `--allow-unsealed` extracts it with
a warning, for an old archive whose source is trusted; `--no-verify` does not
stand for it.

Extraction recreates the directory hierarchy, refuses entry names that would
write outside the target directory, and checks every decrypted file against the
size recorded in the catalog. It refuses to replace a file that already
exists, unless `--overwrite` is given: every destination is looked at first,
so a file in the way stops the extraction before anything is written. With
`--overwrite`, a symbolic link in the way is replaced, not followed.

Each extracted file gets the modification date the archive recorded for it,
the one `list` shows, as the client does. Directories are dated from the
extraction.

## Create

:::caution[Keep a copy]
The official client opens archives produced by `create` without reporting an
alteration: the [integrity seals](/format/integrity/), per-file ones
included, are the ones it would have written. This is checked against two
versions of the free client, 2025.1.14 and 2026.3.6, and no other; that the
client extracts their files byte for byte, archives above 1 MiB and the
PBKDF2 derivation were checked on 2026.3.6 only.
Keep another copy of anything that matters.
:::

```sh
oxzed create -o archive.zed report.pdf notes.txt -l me
oxzed create -o archive.zed data.bin --key-size 256
```

| option | effect |
|---|---|
| `-o`, `--output <PATH>` | archive to produce; an existing file is refused |
| `--overwrite` | replaces the output file if it exists |
| `-q`, `--quiet` | does not print the reminder to keep another copy |
| `-l`, `--login <LOGIN>` | name of the password access entry; default `user` |
| `--key-size <128\|256>` | AES key size; default 128 |
| `--kdf <pkcs12-sha256\|pbkdf2-sha512>` | password derivation; the default, `pkcs12-sha256`, is what the 2025 client writes and the 2026 one still reads, `pbkdf2-sha512` is what the 2026 client writes |
| `--created-with <TEXT>` | text of the field that names the application an archive comes from. Not written by default: the official client then shows "Not available" as the creator. With a text it does not recognise, its Properties window leaves the creator, the date and the encryption blank; the archive opens either way |
| `--template <ARCHIVE>` | copies the auxiliary property set from an archive **the official client wrote** (oxzed's own have none, unless made with `--template`), so that all six [seal digests](/format/integrity/) are emitted rather than four; not needed for the client to accept the archive |
| `--password-stdin` | reads the password from standard input |

Every file lands at the archive's root under its base name, so two files with
the same name are refused. A directory is refused: give the files themselves.
So is a name that could not be extracted again: one holding `/`, `\` or a
control character, `.` or `..`, or one starting like a Windows drive (`C:`).
Each file is recorded with its own modification date, as the client does.
The archive is written beside its destination and renamed into place once
complete: an interrupted `create` leaves no half-written file under that name.
Everything is held in memory: `create` needs about four times the total size
of its inputs, a command that modifies an archive about three times the size
of the archive, even to add one small file or change a password, and
`extract` about twice the archive plus its largest file.

The archive gets a single password access entry,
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

Five commands change an archive that exists, whether oxzed or the official
client created it. Each takes the archive's password, and `--login` when it
has several accesses.

```sh
oxzed add archive.zed notes.txt photo.jpg     # adds files at the root
oxzed rm archive.zed notes.txt folder/old.txt # removes files
oxzed add-user archive.zed bob                # adds a password access
oxzed rm-user archive.zed bob -l alice        # removes an access
oxzed passwd archive.zed -l alice             # changes alice's password
```

| command | option | effect |
|---|---|---|
| all five | `-l`, `--login <LOGIN>` | access entry to open the archive with, when it has several |
| all five | `--password-stdin` | reads the password from standard input |

- **`add`** puts each file at the archive's root under its base name. A name
  already used there is refused: nothing is replaced. To replace a file,
  `rm` it first.
- **`rm`** names each file by its exact path inside the archive, as
  `list --with-names` shows it; case matters. Directories are not removed. If one name matches nothing, nothing is
  removed. The last file can be removed; the archive is then empty.
- **`add-user`** asks for the archive's password, then for the new one, twice.
  With `--password-stdin` they are the first and second lines of standard
  input. The new access opens the same files; nothing is re-encrypted. It is
  an ordinary user, not an administrator, as the users the client adds, and it
  uses the password derivation of the access that opened the archive.

- **`rm-user`** removes an access by its login, password or certificate. The
  access that opens the archive cannot remove itself, so one working secret
  always remains; a mandatory access is refused. Any access can remove any
  other, the creator's included: oxzed does not enforce the client's
  administrator role, and an archive left without an administrator still
  opens in the client.
- **`passwd`** changes the password of the access that opens the archive: the
  only one when there is one, the `--login` one otherwise. It asks for the
  current password, then for the new one, twice; with `--password-stdin` they
  are the first and second lines. The entry keeps its login, rank, date and
  derivation; only the fields that depend on the password are rewritten.

:::caution[What removing an access or changing a password protects]
The file as it is from then on. The archive key is not renewed and the files
are not re-encrypted, so the old secret still opens any copy of the container
made before, and someone who has opened it once may have kept the key. To cut
someone off for good, create a new archive.
:::

The archive is never patched in place. oxzed writes the new container beside
the original, recomputes its [seals](/format/integrity/), reopens it and
checks that every file still reads and every seal holds, and only then puts
it in the original's place. A failure at any step leaves the original
untouched.

Before any of that, the seals of the original are checked, those of the
archive as a whole and the stream seal of every file, and the command stops
without writing anything when one does not hold. The new container is sealed
by oxzed, with the key your password opens: modifying an archive that
someone altered without the password would make that alteration look like
your doing, and the official client would then open it without a warning.
An archive whose seal stream is missing is refused for the same reason.
`oxzed extract --dry-run` shows what the seals of an archive say.

What follows from that:

- the archive's directory must be writable, and have room for a second copy;
- the new file is written as `<archive>.oxzed-<pid>-<n>.tmp`. A failure removes
  it; a killed process leaves it behind, and on Linux the next modification
  of that archive clears it;
- a read-only archive is refused, and a symbolic link is followed: the file
  it points to is the one replaced;
- the archive is locked while it is modified: a second modification started
  meanwhile is refused with `this archive is being modified by another
  process`, and can simply be run again;
- the check reads the whole archive, so a file already damaged before the
  change makes it fail: `rm` that file first.

Everything oxzed does not change is carried over byte for byte: the other
accesses, RSA ones included, and the client's watermark. A removed file's
encrypted data does not stay behind in the container.

:::note[Checked against the client]
ZED! FREE 2026.3.6 opens the result without an alteration warning and
extracts it byte for byte, after each of the five commands on an archive it
created itself, and after them combined on an archive oxzed created; the added
user opens it there too, and the new password is the one it accepts. Not
checked on 2025.1.14.
:::

## Errors

Each failure has its own message, so that a wrong password is never confused
with a damaged archive:

| message | meaning |
|---|---|
| `wrong password` | the password verifier did not match |
| `no access entry for user "..." in this archive` | `--login` names an entry the archive does not have |
| `several password access entries (...): one must be named` | the archive has several; choose one with `--login`. Said before any password is asked |
| `the two passwords differ; nothing was written` | the confirmation typed at the prompt was not the same |
| `no password on standard input: one line is expected per password` | `--password-stdin` met the end of its input |
| `an empty password is refused; nothing was written` | `create`, `add-user` or `passwd` was given an empty new password |
| `reading the password at the terminal (without one, use --password-stdin)` | there is no terminal to prompt on |
| `this file is not a valid MS-CFB container` | not a `.zed` archive |
| `metadata stream missing: not a .zed archive ...` | an MS-CFB file that is not a `.zed` archive |
| `unsupported value for ..., unknown format version` | a format variant this tool does not know |
| `dangerous file name in the archive ...` | an entry name that would escape the target directory |
| `orphan entry ...` / `cycle in the directory hierarchy` / `invalid entry identifier ...` | a malformed hierarchy |
| `... already exists; use --overwrite to replace it` | `extract` would replace a file, or `create` its output |
| `... is one of the files to encrypt ...` / `... cannot be added to itself` | the archive was named among its own inputs |
| `failed to fill whole buffer` | the archive is truncated |
| `damaged archive: an access has no ...` | an access of `_ctlfile` lost one of its fields: every command refuses the archive, `list` included, before any password is asked, as the official client does |
| `malformed TLV structure`, `damaged archive: ...`, `stream ... missing from the container`, `zlib decompression: ...`, `N bytes decrypted, M declared by the catalog` | the archive is damaged; `list` may still show what it held |
| `the command completed, but its output could not be written` | standard output failed, a full disk for instance; the work itself was done |
| `"..." cannot be stored in an archive: ...` | `create` or `add` was given a file whose name could not be extracted again |
| `... is a directory: give the files themselves ...` | `create` or `add` was given a directory |
| `invalid login "...": ...` | `create --login` or `add-user` was given an empty login, or one with control characters |
| `warning: ...: the archive was modified after it was last sealed ...` | `extract`: the file is not as its last writer left it; not an error |
| `the archive has no seal key: ...` | `extract`: nothing in the archive can be checked, because it is older than the seals or because its seal key was removed; `--allow-unsealed` extracts it anyway |
| `...: the stored stream does not match its seal ...` | the file's encrypted data was modified after the archive was created |
| `unsupported access method: this access entry uses an RSA key ...` | `--login` names a certificate access; use a password access of the same archive |
| `no file named "..." in this archive` | `rm` was given a path the archive does not hold |
| `"..." is a directory, not a file` | `rm` was given a directory; it removes files only |
| `this archive is being modified by another process` | another oxzed is modifying it; run the command again once it is done |
| `... is read-only` | `create --overwrite` was given a read-only file to replace |
| `directories nested more than 255 levels deep` | a hostile or damaged catalog |
| `an access entry named "..." already exists in this archive` | `add-user` was given a login already in use |
| `"..." is the access that opened the archive; open it with another one to remove it` | `rm-user` was asked to remove the access it is using |
| `"..." is a mandatory access and cannot be removed` | `rm-user` was given a recovery access |
| `this archive cannot be modified: ...` | the file is read-only, or it has no `_seals` property or no seal key (archives older than the seals), or one of its files carries no seal, or it holds metadata oxzed would lose |
| `the archive was modified after it was last sealed (...); it is left as it was` | `add`, `rm`, `add-user`, `rm-user`, `passwd`: the seals of the archive do not hold, and the command would have sealed it anew; nothing was written |
| `the modified archive failed its own check (...)` | the rewritten archive did not read back correctly, the original is untouched |
| `two entries are named "..." in the same directory` | a name used twice, in the archive or among the files given to `create` or `add` |
