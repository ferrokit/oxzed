<p align="center">
  <img src="doc/src/assets/oxzed-logo.svg" alt="oxzed" width="378">
</p>

# oxzed

A Rust tool to read and write `.zed` encrypted archives
(Prim'X ZED!). The name joins *ox*ide, as in rust, the language it is written in,
and *zed*, the format it reads.

An **interoperability** project: it automates access to archives whose password
you already hold, which the official client also allows. It bypasses nothing and
cracks nothing; everything goes through the secret.

## Quickstart

```sh
cargo install --git https://github.com/AYDEV-FR/oxzed --locked

oxzed create -o secret.zed -l alice report.pdf   # asks for alice's password, twice
oxzed list secret.zed --with-names               # accounts and file names
oxzed extract secret.zed -o out/                 # decrypts into out/

oxzed add-user secret.zed bob                    # a second account, with its own password
oxzed add secret.zed notes.txt -l alice          # adds a file
oxzed rm secret.zed report.pdf -l alice          # removes a file
oxzed passwd secret.zed -l alice                 # changes alice's password
oxzed rm-user secret.zed bob -l alice            # removes bob's account
```

What `create` writes opens in ZED! FREE (checked on 2025.1.14 and 2026.3.6)
with the login `alice` and that password; the commands that modify a container
were checked on 2026.3.6 only. And `extract` works the same on a container received from someone
using ZED!. The [quickstart](doc/src/content/docs/quickstart.md) walks through
it; [Usage](#usage) below has every option.

## Legal notice

- oxzed is meant for **interoperability** with archives you own or are
  authorised to open. **Every operation that touches encrypted content requires
  the password.** It contains no password cracking and no bypass of any access
  control or licensing mechanism.
- It is **not affiliated with, endorsed by or supported by Prim'X Technologies**.
  ZED! and the other names mentioned are trademarks of their respective owners.
- This is **not legal advice**. Users are responsible for complying with the
  law of their jurisdiction and with the licence terms of any software they use.

The full notice is in the documentation: [`doc/src/content/docs/legal.md`](doc/src/content/docs/legal.md)
(page `/legal/` of the site).

## Documentation

The format, the official client and the sources are documented in a
[Starlight](https://starlight.astro.build) site, in English, published at
**<https://aydev-fr.github.io/oxzed/>** and kept under `doc/`:

```sh
cd doc && npm install && npm run dev      # http://localhost:4321/oxzed/
```

Every push to `main` rebuilds and redeploys the site through
[`.github/workflows/pages.yml`](.github/workflows/pages.yml).

## Installation

oxzed is built from source with Cargo. It needs Rust 1.98 or later
([rustup.rs](https://rustup.rs)), a C linker (`gcc` or `clang`) and, for
`--git`, `git`. Once built it has no system dependency and needs no network
access. It is developed and tested on Linux only; no binary is published and
other platforms are untested.

```sh
cargo install --git https://github.com/AYDEV-FR/oxzed --locked
```

Or from a clone of this repository:

```sh
cargo install --path . --locked     # installs `oxzed` into ~/.cargo/bin
oxzed --version
```

Or build without installing:

```sh
cargo build --release               # binary: target/release/oxzed
cargo run --release -- list archive.zed
```

`--locked` uses the exact dependency versions recorded in `Cargo.lock`.

## Usage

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

`oxzed <command> --help` describes every option.

### Passwords

The password is never a command-line argument, where it would be visible
to other processes and kept in the shell history. It is either prompted for
interactively, or read from standard input, one line per password asked, with
`--password-stdin`:

```sh
oxzed extract archive.zed -o out/                       # prompts
pass show zed/archive | oxzed extract archive.zed -o out/ --password-stdin
```

`create` asks for the password twice when it prompts: a typo there would
produce an archive nobody can open.

### Inspect an archive

```sh
oxzed list archive.zed                 # metadata, no password needed
oxzed list archive.zed --with-names    # also decrypts the real file names
oxzed list archive.zed -v              # adds file identifiers and MS-CFB streams
```

Without a password, `list` already shows the creating application, the
encryption mode and key size, the access entries, and the full hierarchy with
sizes and dates, under half-anonymized names such as `File1.txt`. The real
names are encrypted; `--with-names` decrypts them.

### Extract

```sh
oxzed extract archive.zed -o out/            # writes the files into out/
oxzed extract archive.zed --dry-run          # decrypts everything, writes nothing
oxzed extract archive.zed -o out/ -l alice   # chooses the access entry
oxzed extract archive.zed -o out/ --overwrite  # replaces existing files
oxzed extract archive.zed -o out/ --no-verify  # extracts despite a wrong seal
```

`--login` is only needed when an archive has several password access entries.
Extraction refuses entry names that would write outside the target directory,
checks every decrypted file against the size recorded in the catalog, and
refuses to replace a file that already exists, unless `--overwrite` is given,
before writing anything. It also checks each file's keyed seal first and stops on a mismatch, as
the official client does: the archive was modified after its creation.
`--no-verify` turns that into a warning. The archive as a whole is checked
too: if it is not as its last writer sealed it, a warning says so.

Each failure has its own message, so that a wrong password is never confused
with a damaged archive; the
[usage page](doc/src/content/docs/usage.md#errors) lists the ones a user meets.

### Create

```sh
oxzed create -o archive.zed report.pdf notes.txt -l me
oxzed create -o archive.zed data.bin --key-size 256
oxzed create -o archive.zed data.bin --kdf pbkdf2-sha512

# All six integrity seals, by copying the watermark property set from an
# archive the official client wrote.
oxzed create -o archive.zed data.bin --template reference.zed
```

`--template` copies the auxiliary property set (`CONTENTS`, `prop0005`) from an
archive the official client wrote (oxzed's own have none), which makes the third seal pair computable, six digests rather
than four. It is not needed for the client to accept the archive: that was
tested both ways. oxzed ships no such blob; it is specific to the installation
that produced it.

Every file lands at the archive's root under its base name, so two files with
the same name are refused, as are a directory and a name that could not be
extracted again. Each file keeps its modification date, which `extract`
restores. `--quiet` drops the reminder printed at each creation. An existing output file is not replaced without
`--overwrite`, and an empty password is refused. The archive gets one password access entry, named
after `--login` (default `user`). The key size defaults to AES-128, the only size the free official client
produces; `--key-size 256` is available.

The password derivation defaults to `pkcs12-sha256`, what ZED! FREE 2025.1.14
writes and what 2026.3.6 still reads. `--kdf pbkdf2-sha512` writes what
2026.3.6 writes itself; an older client is not expected to read it.

The integrity seal, including the stream whose digest covers the whole
container, is always written: that is what makes the client accept the
archive without reporting an alteration. An archive without it is flagged by
the client and opened read-only.

### Modify

```sh
oxzed add archive.zed notes.txt photo.jpg     # adds files at the root
oxzed rm archive.zed notes.txt folder/old.txt # removes files, named by their path in the archive
oxzed add-user archive.zed bob                # adds a password access
oxzed rm-user archive.zed bob -l alice        # removes an access; not the one in use
oxzed passwd archive.zed -l alice             # changes alice's password
```

All five take the archive's password, and `--login` when it has several
accesses. `add` refuses a name already used at the root rather than replace
the file; `rm` does not remove directories; `add-user` asks for the archive's
password, then twice for the new one, and so does `passwd`.

`rm-user` and `passwd` protect the file from then on. The archive key is not
renewed: the old secret still opens any copy made before.

The archive is never patched in place: the new container is written beside
the original, sealed, reopened and checked, then put in its place, so a
failure leaves the original untouched. A second modification started while
one is running is refused. The other accesses and the client's
watermark are carried over byte for byte.

`list --with-names` on an archive with nested directories:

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
```

## Status

| | |
|---|---|
| `list` | ✅ metadata, hierarchy, access entries: no secret needed |
| `list --with-names` | ✅ real names (requires the secret) |
| `extract` | ✅ **byte for byte identical** to the original plaintext |
| `create` | ✅ archives the official client opens **without a warning** and extracts |
| `add`, `rm` | ✅ add and remove files in an existing archive, oxzed's or the client's; the client opens the result **without a warning** |
| `add-user` | ✅ adds a password access; the added user opens the archive in the client |
| `rm-user`, `passwd` | ✅ remove an access, change a password; the client opens the result **without a warning**, with the new password |
| several password accesses | ✅ read and written: `add-user` adds one, `--login` chooses one |
| access by RSA certificate | ❌ listed, not usable to open the archive |
| creating or removing directories, renewing the archive key | ❌ |

Validated against the official client in two versions, **ZED! FREE 2025.1.14**
and **ZED! FREE 2026.3.6**:

- extraction byte for byte identical on four archives produced by the 2025
  client and five produced by the 2026 one, which derives the key from the
  password differently (PBKDF2 with HMAC-SHA-512 instead of the PKCS#12
  method); among them a 37-entry tree with Unicode names and an archive with
  two password accesses;
- our **re-encryption reproduces exactly** the streams the client wrote
  (compared at the compressed level, not at the plaintext level);
- an archive produced by `create` **opens in the official client**, which
  decrypts its file names and **extracts its files**, byte for byte: every
  file carries the two keyed seals the client checks before extracting, and
  `extract` checks them the same way. Checked on 2026.3.6 with 27 files at
  the format's boundary sizes in AES-128 and AES-256 under both password
  derivations, with 250 files, and with a 20 MB file;
- every file's stream is named with the **thirty characters** the client looks
  for. Stripping trailing zero bytes, as the 2017 extractor does, gives a
  shorter name for one identifier in 256, and the client then hides the file;
- oxzed **modifies** existing archives: after `add`, `rm`, `add-user`,
  `rm-user` or `passwd`, on an
  archive the 2026 client created or one oxzed created, that client opens the
  result without a warning and extracts it byte for byte, under the added
  access too, and with three accesses where its own free edition writes two;
- the 2026 client can then **edit** such an archive, add a file, add a user,
  delete, rename, and oxzed reads the result back under either access;
- the derivation of the `_seals` integrity digests is **identified and
  reproduced**: each sealed object carries a pair (SHA-256, then
  HMAC-SHA-256 of that SHA-256 under the secondary key of the `801c0600`
  block). The recipe reproduces the client's six digests on all four fixtures,
  which `tests/seals.rs` checks;
- the seal stream `~zedCFSTG_PGI_SEAL_STREAM` is **reproduced byte for byte**,
  root digest included:
  `HMAC-SHA-256(secondary key, SHA-256(container, seal payload masked with 0xa5) || date)`;
- above 1 MiB the container is hashed **in 1 MiB segments**, whose SHA-256 are
  concatenated in that message in place of the single one. This reproduces the
  digest **ZED! FREE 2026.3.6** wrote in a 3 MB archive of its own, and that
  client accepts what oxzed writes at 1 MiB and 2 MiB exactly, on two and three
  segments, in AES-128 and AES-256;
- **archives `create` produces are accepted by the official client with no
  alteration warning**: the condition under which it would set them read-only.
  Established on ZED! FREE 2025.1.14 running natively on x86-64, with an
  untouched client archive as control in the same session.

What is not covered: access by RSA certificate is not implemented, though its
wrapping is identified (RSA-OAEP with SHA-256); no AES-256 archive produced by
an official client was available for comparison, the free edition writing
AES-128 only. Archives **larger than 1 MiB**, the PBKDF2 derivation, the
per-file seals and extraction by the client were checked against ZED! FREE
2026.3.6 only: no 2025.1.14 client was at hand when they were worked out. No
older version and no paid edition was tested.
Keep another copy of anything that matters.

## What the format holds in store

The [reverse-engineered 2017 specification](references/zed.md) remains reliable
on the structure, but 2025 and 2026 archives depart from it on seven points, all
documented and **established by observation**:

| divergence | consequence |
|---|---|
| per-entry IV: `IV = files_iv XOR file_id` | the spec announces a shared IV; `zedie.py` cannot decrypt a 2025 archive |
| OLEPS properties at indices 4/5/6 | the spec says 3/4; resolved through the dictionary, never by index |
| `_ctlfile` version = `0200` | the spec says `0100`; the client **rejects** `0100` |
| `is_dir` on **1 byte** | the spec announces a `uint32be` |
| `login_md5` required | presented as a mere index, it is mandatory |
| `_catalog` header | five constant fields absent from the spec |
| undocumented fields | `801c0600` wrapped secondary key (it keys the integrity seals) and several constants, some of them required |

## Security

- `#![forbid(unsafe_code)]`, no `unwrap`/`expect` in the library.
- Keys and passwords wiped from memory (`zeroize`).
- `extract::safe_filename` rejects names that would write outside the target
  directory (`../`, separators, `.`, `..`, control characters, Windows absolute
  paths). An archive often arrives by e-mail: its content is untrusted input.
- No command replaces an existing file unless asked to: `extract` and
  `create` need `--overwrite`, `add` refuses a name already in the archive.
- With `--password-stdin`, a missing line is an error and an empty new
  password is refused: a broken pipeline cannot produce an unprotected archive.
- Extraction warns when the container is not as its last writer sealed it,
  the check behind the client's alteration warning, and decompression
  stops at the size the catalog declares, which defuses a zlib bomb.
- Names and logins read from an archive are printed with their control
  characters replaced, so they cannot drive the terminal.
- Distinct errors: wrong password, unrecognised format, unknown version,
  malformed hierarchy (orphan, cyclic, or with shared identifiers).
- No network dependency, no telemetry.

## Tests

120 tests, including:

- **differential** tests against four archives from the 2025 client and five
  from the 2026 one, byte for byte, including the six `_seals` digests of each,
  the root digest of a three-segment container, and both per-file seals of
  every file the 2026 client wrote;
- **vectors** taken from `zedie.py` (PKCS#12, CTS, STREAM, chunk IV), from
  RFC 4231 (HMAC-SHA-256), and for PBKDF2-HMAC-SHA-512 the published ones plus
  a verifier written by the 2026 client;
- **edge cases**: empty file, sizes 15/16/17 (CTS↔STREAM switch), 511/512/513
  (chunk boundary), 100 KB compressible and incompressible, AES-256 round trips;
- **hostile inputs**: archives truncated and corrupted at many offsets, path
  traversal names, tricky Unicode, cyclic or orphan hierarchies, a directory
  that is its own child, absurd counts, content larger than declared;
- **modifications** (`tests/edit.rs`): after `add`, `rm`, `add-user`,
  `rm-user` and `passwd`, every other file reads back as before and every seal holds, on oxzed's
  archives and on a copy of one the 2026 client wrote; a refused change
  leaves the archive byte for byte as it was;
- **the binary itself** (`tests/cli.rs`): listing a hostile archive, refusing
  to overwrite, refusing duplicate names, refusing a file whose stream was
  modified after creation.

Fixtures contain encrypted material and are **not versioned**; tests that depend
on them skip themselves cleanly when they are absent. See
[`tests/README.md`](tests/README.md) for what they contain and how to regenerate
them.

```sh
cargo test
cargo clippy --all-targets
```

## Licence

MIT, see [`LICENSE`](LICENSE).

The project stands on two pieces of earlier work, neither of which is
redistributed here under its own terms by accident:

- **the 2017 format specification** by Sylvain Beucler, kept in the repository
  as `references/zed.md`. It carries its own permissive notice, which the file
  preserves: copying and distribution, with or without modification, are
  permitted provided the copyright notice and that notice are preserved;
- **`zedie.py`**, the reference extractor by Loic Dachary, 2017, published
  under the GPL-3.0-or-later. It is **not** redistributed here. Its unit tests
  supplied several of the vectors this code is checked against. These are
  facts about the format, not code: oxzed is an independent implementation in
  Rust, and nothing in it is copied from that file.

A file format is not copyrightable, and neither are test vectors. The credit
above is owed all the same, because without those two documents this project
would not exist.
