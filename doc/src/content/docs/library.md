---
title: The library
description: Use oxzed from a Rust program, to read, create and modify .zed archives.
---

oxzed is a Rust library as well as a command-line tool: the tool is built on
the library and on nothing else, so everything it does to an archive, a
program can do.

This page presents the interface. The reference, with every type and
function, is generated from the source:

```sh
cargo doc --no-deps --open
```

## Add it to a project

The crate is on [crates.io](https://crates.io/crates/oxzed):

```toml
[dependencies]
oxzed = { version = "1", default-features = false }
```

`default-features = false` leaves out the `cli` feature, which only the
command-line tool needs, and the three dependencies that come with it.

It needs Rust 1.98 or later. The library contains no `unsafe` code and does
not panic on what it reads, hostile archives included: every failure is an [`Error`](#errors).

## Read an archive

Reading has two steps, which are two types:

- `Archive` is the file opened **without a secret**: the encryption
  parameters, the accounts, the catalog with sizes and dates. See
  [what is readable without a secret](/format/overview/#what-is-readable-without-a-secret).
- `Unlocked` is what a password gives: the real names and the contents.

```rust
use oxzed::Archive;

fn main() -> oxzed::Result<()> {
    let archive = Archive::open("secret.zed")?;
    for access in archive.accesses() {
        println!("account: {}", access.login);
    }

    let mut unlocked = archive.unlock(Some("alice"), "the password")?;
    for item in unlocked.items()? {
        if item.is_dir() {
            continue;
        }
        let data = unlocked.read(&item)?;
        println!("{}: {} bytes", item.path().display(), data.len());
    }
    Ok(())
}
```

`unlock` takes the login of the account, or `None` when the archive has a
single password account. A wrong password is `Error::WrongPassword`, and
leaves the `Archive` usable for another attempt. `Unlocked` owns what it
needs: it can be returned from a function or kept in a structure, without
the `Archive` it came from.

### What is checked for you

| method | what it guarantees |
|---|---|
| `items()` | every path is relative and safe to join to a destination directory: a name with a separator, `..`, a control character or a drive prefix is an error, as are two entries landing on the same path. Each directory comes before what it contains. |
| `read()` | a file whose stored stream no longer matches its [seal](/format/integrity/#a-pair-of-seals-per-file) is refused before anything is decrypted, as the official client does, and so is every file of an archive that has no seal key. The content is the size the catalog declares, or it is an error. |
| `defects()` | what, in the archive as a whole, does not match its seals: the check behind the client's alteration warning. A list of `Defect` values, empty when all holds; a seal that was removed is a defect too, and so is a missing seal key, `Defect::NoSealKey`. |

`read_contents()` also returns what each seal says, and `read_unverified()`
refuses nothing on account of the seals, for a program that wants to decide
for itself, as `oxzed extract --no-verify` does.

An archive that has no seal key is refused by `read()` and
`read_contents()`, with `Error::NoSealKey`. The key is stored where no
password protects it: an archive of the 2017 format has none, and neither has
one it was removed from, so that nothing tells an old archive from a
modified one. `read_unverified()` reads it, and what it returns is then
vouched for by nothing.

In an archive that has its seal key, a file that carries no seal is read,
and `read_contents()` reports `Verdict::Absent`: the seal was removed from
the catalog, which `defects()` reports. For data from an unknown source,
require `defects()` to be empty, or `stream_seal == Verdict::Valid`, before
trusting what was read.

The library returns bytes and writes no extracted file. Joining
`item.path()` to a directory, creating the parents, deciding about files
already there and about symbolic links, and restoring `item.modified()` are
the caller's; `src/main.rs` shows how the tool does it.

## Create an archive

```rust
use oxzed::create::{create_with, Input, KeySize, Options};
use oxzed::crypto::Derivation;

fn main() -> oxzed::Result<()> {
    let files = [
        Input::new("notes.txt", b"hello".to_vec()),
        Input::new("report.csv", b"a;b\n".to_vec()).modified(1_704_067_200),
    ];
    let options = Options::new("alice")
        .key_size(KeySize::Aes256)
        .derivation(Derivation::Pbkdf2Sha512);
    create_with("secret.zed", "the password", &files, &options)
}
```

`create(path, login, password, files)` is the same with the defaults:
AES-128 and the password derivation both client versions read. The
[`create` options of the tool](/usage/#create) say what each choice means for
compatibility.

Every file lands at the archive's root. The archive is written beside its
destination and renamed into place once complete: a creation that fails
leaves nothing under the requested name. A file already there is replaced,
keeping its permissions, unless it is read-only (`Error::ReadOnly`);
`Options::overwrite(false)` makes any existing file an
`Error::AlreadyExists` instead.

## Modify an archive

The functions of `oxzed::edit` are the five commands of the tool:

| function | effect |
|---|---|
| `add_files` | adds files at the root; a name already used there is refused |
| `remove_files` | removes files, named by their path in the archive |
| `add_password_access` | adds an account with its own password |
| `remove_access` | removes an account, never the one in use |
| `change_password` | changes the password of the account in use |

```rust
use oxzed::create::Input;
use oxzed::edit;

fn main() -> oxzed::Result<()> {
    let path = "secret.zed";
    edit::add_files(path, Some("alice"), "the password", &[Input::new("more.txt", b"more".to_vec())])?;
    edit::add_password_access(path, Some("alice"), "the password", "bob", "bob's password")
}
```

Each one first checks the seals of the original, those of the archive as a
whole and the stream seal of every file, and fails with `Error::Altered` or
`Error::SealMismatch` when one does not hold: writing the archive back seals
it anew, which would vouch for a change made by someone without the
password. It then writes the new archive beside the original, reopens and
checks it, and puts it in its place: a failure leaves the original untouched. The
[limits of the commands](/usage/#modify-an-archive) are those of the
functions.

## Errors

Every fallible function returns `oxzed::Result<T>`, whose error is the `oxzed::Error`
enumeration. Its variants separate what a program reacts to differently:

| variant | meaning |
|---|---|
| `WrongPassword` | the password is not that account's |
| `NoSuchUser`, `AmbiguousUser` | the login is unknown, or several accounts exist and none was named |
| `UnsupportedAccess` | the account cannot be used, such as one by RSA certificate |
| `NotCfb`, `MissingMetadataStream` | the file is not a `.zed` archive |
| `UnsupportedValue` | a code oxzed does not know: most likely a newer format |
| `SealMismatch` | a file was modified after the archive was sealed |
| `NoSealKey` | the archive has no seal key, so nothing in it can be checked: it is older than the seals, or the key was removed |
| `UnsafeFilename`, `DuplicateName` | a hostile or ambiguous name in the archive |
| `UnusableName`, `BadLogin`, `DuplicateName` | a name or a login the caller gave cannot be stored |
| `NoSuchFile`, `IsDirectory`, `UserExists`, `RemovingOwnAccess`, `MandatoryAccess` | the change asked for does not apply to this archive |
| `Malformed…`, `Damaged`, `OrphanEntry`, `HierarchyCycle`, `HierarchyTooDeep`, `Decompression`, `SizeMismatch` | the archive is damaged |
| `Locked` | another process is modifying the archive: try again |
| `AlreadyExists`, `ReadOnly` | the destination is not to be replaced |
| `Altered` | a function of `edit` was given an archive that is not as its last writer sealed it; it is left as it was |
| `NotEditable`, `EditCheck` | the archive cannot be modified safely; it is left as it was |
| `Io` | the file could not be read or written |

The enumeration is marked `#[non_exhaustive]`: match it with a wildcard arm,
as later versions may add variants. `Display` gives the message the tool
prints, listed in [Errors](/usage/#errors), where the tool sometimes adds a
hint. Returning the error from `main`, as the examples of this page do to
stay short, prints its `Debug` form instead.

## Below the files

The other modules are the format itself, layer by layer, for a program that
needs more than files. Each matches a page of this documentation:

| module | what it holds | described in |
|---|---|---|
| `cfb`, `oleps` | the container and its property set | [OLEPS metadata](/format/metadata/) |
| `meta` | the parsed metadata: parameters, accounts, catalog | [The `_ctlfile`](/format/ctlfile/) |
| `tlv` | the tag-length-value encoding | [TLV structures](/format/tlv/) |
| `crypto`, `extract` | key derivation and content encryption | [Content encryption](/format/encryption/), [Access and keys](/format/access/) |
| `seals` | the integrity seals | [Integrity seals](/format/integrity/) |

`oxzed::read_metadata(path)` returns the `Metadata` structure directly, for a
program that only inspects archives.

`Archive`, `create`, `edit` and `Error` are what the version number speaks
for. These modules follow what is known of the format: a structure can gain
a field in a minor version, and the [changelog](https://github.com/ferrokit/oxzed/blob/main/CHANGELOG.md)
says so.

## What to keep in mind

- **Passwords are `&str`** that the caller owns. The keys derived from them
  are wiped from memory when dropped; wiping the password itself is the
  caller's business, for instance with the `zeroize` crate.
- **Everything is held in memory**: creating takes about four times the
  total size of the inputs, modifying about three times the size of the
  archive. Reading an archive from an unknown source can take much more than
  its size on disk: a file inflates to the size its catalog entry declares,
  which whoever made the archive chose, and without limit if the entry
  declares none. `Item::size()` lets a caller refuse beforehand.
- **Passwords are not judged**: an empty one is accepted. The tool refuses
  it; a program should too.
- **Blocking and synchronous**: key derivation is slow by design, a tenth of
  a second in a release build and several seconds in a debug one. Call it from a worker thread in an interactive program.
- **One writer at a time**: a second modification of the same archive started
  while one is running is refused.
- **Not supported**: opening an archive by RSA certificate, creating
  directories, renewing the archive key. See the [roadmap](/roadmap/).

## Examples in the repository

Three programs under `examples/`, to run and to start from:

```sh
cargo run --example create_archive -- secret.zed alice 'the password'
cargo run --example read_archive   -- secret.zed alice 'the password'
cargo run --example modify_archive -- secret.zed alice 'the password'
```

They take the password as an argument to stay short. A real program asks for
it instead: an argument is visible to other processes and kept in the shell
history.
