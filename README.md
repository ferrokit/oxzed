<p align="center">
  <img src="doc/src/assets/oxzed-logo.svg" alt="oxzed" width="378">
</p>

# oxzed

A command-line tool and a Rust library to read, create and modify `.zed`
encrypted archives, the format of Prim'X ZED!. The name joins *ox*ide, as in
Rust, the language it is written in, and *zed*, the format it reads.

An **interoperability** project: it does what the official client does with a
password you already hold. It bypasses nothing and cracks nothing; everything
goes through the secret.

Documentation, in English and in French: **<https://aydev-fr.github.io/oxzed/>**

## Quickstart

```sh
cargo install oxzed --locked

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
with the login `alice` and that password; the commands that modify a container,
and extraction by the client, were checked on 2026.3.6 only. And `extract` works the same on a container
received from someone using ZED!.

The [quickstart](https://aydev-fr.github.io/oxzed/quickstart/) walks through these commands one by one, and
[Usage](https://aydev-fr.github.io/oxzed/usage/) has every option, the exit statuses and what each error
message means. `oxzed <command> --help` describes the options too.

## Installation

| | |
|---|---|
| A pre-built binary | Linux (x86-64, ARM 64, static), macOS (Apple silicon, Intel) and Windows, on the [releases page](https://github.com/AYDEV-FR/oxzed/releases) |
| With Cargo | `cargo install oxzed --locked` (Rust 1.98 or later and a C linker) |
| A container image | `ghcr.io/aydev-fr/oxzed`, the binary alone, and `ghcr.io/aydev-fr/oxzed:alpine`, with a shell for CI jobs |
| From source | `cargo install --path . --locked` in a clone |

```sh
docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD:/work" \
    ghcr.io/aydev-fr/oxzed:1 list secret.zed
```

Once installed, oxzed has no system dependency and needs no network access.
The test suite runs on Linux, macOS and Windows before each release; the
comparison with the official client was made on Linux.

Every archive and every image comes with a signed build provenance and a
signed SBOM, which `gh attestation verify` checks. The
[installation page](https://aydev-fr.github.io/oxzed/install/) has the
details, and a GitLab CI example.

## The library

The same crate is a library: the command-line tool is built on it and nothing
else. A program that only needs the library leaves the tool's dependencies
out:

```toml
[dependencies]
oxzed = { version = "1", default-features = false }
```

```rust
use oxzed::create::{create, Input};
use oxzed::Archive;

fn main() -> oxzed::Result<()> {
    let path = "secret.zed";
    create(path, "alice", "the password", &[Input::new("notes.txt", b"hello".to_vec())])?;

    let archive = Archive::open(path)?;           // no password needed yet
    let mut unlocked = archive.unlock(Some("alice"), "the password")?;
    for item in unlocked.items()? {
        let data = unlocked.read(&item)?;         // refused if its seal does not match
        println!("{}: {} bytes", item.path().display(), data.len());
    }
    Ok(())
}
```

`oxzed::edit` adds and removes files and accesses and changes a password. The
[library page](https://aydev-fr.github.io/oxzed/library/) presents the API, `cargo doc --open` gives its
reference, and [`examples/`](examples/) holds three programs to start from.

## Status

| | |
|---|---|
| `list` | ✅ metadata, hierarchy, access entries: no secret needed |
| `list --with-names` | ✅ real names (requires the secret) |
| `extract` | ✅ **byte for byte identical** to the original plaintext |
| `create` | ✅ archives the official client opens **without a warning** and extracts |
| `add`, `rm` | ✅ add and remove files in an existing archive, oxzed's or the client's; the client opens the result **without a warning** |
| `add-user`, `rm-user`, `passwd` | ✅ add and remove a password access, change a password; the client opens the result **without a warning** |
| several password accesses | ✅ read and written: `add-user` adds one, `--login` chooses one |
| access by RSA certificate | ❌ listed, not usable to open the archive |
| creating or removing directories, renewing the archive key | ❌ |

Validated against the official client in two versions, **ZED! FREE 2025.1.14**
and **ZED! FREE 2026.3.6**; no older version and no paid edition was tested.
[The level of evidence for each result](https://aydev-fr.github.io/oxzed/client/method/#level-of-evidence-for-each-result) gives the detail and
its limits. Keep another copy of anything that matters.

## Roadmap

Not started, in the order they are planned:

1. **Access by RSA certificate**: open an archive with a private key, and
   write such an access. The wrapping is identified (RSA-OAEP with SHA-256).
2. **Mounting a container**: browse an archive as a directory instead of
   extracting it.
3. **A graphical interface** on top of the library.

The [roadmap page](https://aydev-fr.github.io/oxzed/roadmap/) says what each one needs.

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

- `unsafe` code is forbidden crate-wide, and the library has no `unwrap` or
  `expect`: what it reads, hostile or damaged, ends in an error.
- Keys and passwords wiped from memory (`zeroize`).
- `extract::safe_filename` rejects names that would write outside the target
  directory (`../`, separators, `.`, `..`, control characters, Windows absolute
  paths). An archive often arrives by e-mail: its content is untrusted input.
- No command replaces an existing file unless asked to: `extract` and
  `create` need `--overwrite`, `add` refuses a name already in the archive.
- With `--password-stdin`, a missing line is an error and an empty new
  password is refused: a broken pipeline cannot produce an unprotected archive.
- Extraction warns when the container is not as its last writer sealed it,
  the check behind the client's alteration warning; a seal that was removed
  counts as one that does not match. A file that inflates past the size its
  catalog entry declares is refused.
- Archives are written beside their destination and renamed into place: a
  failure leaves no half-written file, and the original untouched.
- Names and logins read from an archive are printed with their control
  characters replaced, so they cannot drive the terminal.
- Distinct errors: wrong password, unrecognised format, unknown version,
  malformed hierarchy (orphan, cyclic, or with shared identifiers).
- No network dependency, no telemetry.

## Tests

129 tests and 4 documentation examples, including:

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
  `rm-user` and `passwd`, every other file reads back as before and every seal
  holds, on oxzed's archives and on a copy of one the 2026 client wrote; a
  refused change leaves the archive byte for byte as it was;
- **the library's own interface** (`tests/archive.rs`) and **the binary
  itself** (`tests/cli.rs`): listing a hostile archive, refusing to overwrite,
  refusing duplicate names, refusing a file whose stream was modified after
  creation.

Fixtures contain encrypted material and are **not versioned**; tests that depend
on them skip themselves when they are absent, and still count as passed. See
[`tests/README.md`](tests/README.md) for what they contain and how to regenerate
them.

```sh
cargo fmt --check
cargo clippy --all-targets
cargo test
cargo doc --no-deps
```

The same four run on every pull request
([`.github/workflows/rust.yml`](.github/workflows/rust.yml)).

## Repository

| | |
|---|---|
| `src/` | the library, and the command-line tool in `main.rs` and `cli.rs` |
| `examples/` | three programs using the library |
| `tests/` | the test suites |
| `research/` | the programs that established the format, kept runnable |
| `tools/` | scripts driving the official client in a sandbox |
| `references/` | the 2017 specification |
| `doc/` | the documentation site ([Starlight](https://starlight.astro.build)) |
| `Dockerfile` | the two container images |

```sh
cd doc && npm install && npm run dev      # http://localhost:4321/oxzed/
```

Every push to `main` rebuilds and redeploys the site through
[`.github/workflows/pages.yml`](.github/workflows/pages.yml). A tag `vX.Y.Z`
publishes that version through
[`.github/workflows/release.yml`](.github/workflows/release.yml): the binaries
on the GitHub release, the images on ghcr.io, the crate on crates.io. Changes
are listed in [`CHANGELOG.md`](CHANGELOG.md).

## Legal notice

- oxzed is meant for **interoperability** with archives you own or are
  authorised to open. **Every operation that touches encrypted content requires
  the password.** It contains no password cracking and no bypass of any access
  control or licensing mechanism.
- It is **not affiliated with, endorsed by or supported by Prim'X Technologies**.
  ZED! and the other names mentioned are trademarks of their respective owners.
- It follows a strict **clean-room implementation** policy: all container
  parsing and cryptographic behaviour is developed strictly from public
  technical standards, published research, independent open-source
  specifications and implementations, and black-box verification against the
  official client and test fixtures, without decompiling or copying
  proprietary Prim'X software.
- It draws on the **public 2017 specification** and on **observation of the
  free client**: the archives it produces and how it reacts to archives
  submitted to it. Its purpose is interoperability. See
  [the method](https://aydev-fr.github.io/oxzed/client/method/) and
  [the sources](https://aydev-fr.github.io/oxzed/sources/), which cite the
  other published work on the format.
- This is **not legal advice**. Users are responsible for complying with the
  law of their jurisdiction and with the licence terms of any software they use.

The full notice is [in the documentation](https://aydev-fr.github.io/oxzed/legal/).

## Licence

MIT, see [`LICENSE`](LICENSE).

The project stands on two pieces of earlier work, neither of which is
redistributed here under its own terms by accident:

- **the 2017 format specification** by Sylvain Beucler, kept in the repository
  as `references/zed.md`. It carries its own permissive notice, which the file
  preserves: copying and distribution, with or without modification, are
  permitted provided the copyright notice and that notice are preserved;
- **`zedie.py`**, the reference extractor by Loïc Dachary, 2017, published
  under the GPL-3.0-or-later. It is **not** redistributed here. Its unit tests
  supplied several of the vectors this code is checked against. These are
  facts about the format, not code: oxzed is an independent implementation in
  Rust, and nothing in it is copied from that file.

A file format is not copyrightable, and neither are test vectors. The credit
above is owed all the same, because without those two documents this project
would not exist.
