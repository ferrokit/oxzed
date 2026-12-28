# Tests

```sh
cargo test
```

Most tests are self-contained: they build archives with `oxzed` itself and
check round trips, edge cases and hostile inputs.

`seals.rs` is differential in a narrower way than the others: rather than
comparing plaintext, it recomputes the six `_seals` digests of each fixture and
compares them with what the official client wrote. It is what keeps
`src/seals.rs` from resting on a single run of `research/seal_search.rs`.

The **differential** tests need archives produced by the official client. Those
fixtures live in `tests/fixtures/`, which is **not versioned**, they contain
encrypted material, and the proprietary client cannot be redistributed. Tests
that depend on a missing fixture print a notice and skip themselves, so a fresh
clone still passes.

## Fixtures

The first four were produced by ZED! FREE 2025.1.14 (Ubuntu 22.04 package) in the sandbox
described in `tools/README.md`. Throwaway test credentials, also present in the
test code:

- login: `oxidezed`: the project's earlier name, stored inside the fixture
  archives as data; the tests check it, so it is kept as is.
- password: `ChangeMe!`

| file | content | what it exercises |
|---|---|---|
| `test1.zed` | `hello.txt` (17 B), `notes.txt` (30 B), `random.bin` (4,096 B) | basic extraction, re-encryption byte for byte |
| `test2.zed` | `hello.txt` | comparison of two independent archives: constants vs per-archive values |
| `test3.zed` | 12 edge-case files + one subdirectory | size boundaries, empty file, `is_dir` |
| `test4.zed` | two nested directories with the same name, two files with the same name, an empty directory | topological ordering of the hierarchy |

Plaintext references, compared byte for byte by the tests:

- `test1-plain/`: the three files of `test1.zed` (`test2.zed` reuses `hello.txt`);
- `test3-plain/`: the twelve edge-case files, also reused by `test4.zed`.

`test3-plain/` holds:

| file | size | purpose |
|---|---|---|
| `vide.bin` | 0 B | empty plaintext still yields an 8-byte zlib stream |
| `un_octet.bin` | 1 B | smallest non-empty content |
| `taille_15/16/17.bin` | 15–17 B | CTS → STREAM fallback at 16 bytes |
| `taille_511/512/513.bin` | 511–513 B | 512-byte chunk boundary |
| `gros_incompressible.bin` | 100,000 B | many chunks, zlib expansion |
| `gros_nuls.bin` | 100,000 B | extreme compression |
| `nom avec espaces.bin` | 300 B | non-trivial file name |
| `accentue.txt` | 24 B | readable text |

The file and directory names are French because they are the actual names
stored in the fixtures; the tests compare against them.

### ZED! FREE 2026.3.6

Five more, produced by ZED! FREE 2026.3.6 (Rocky Linux 9 package), login
`refuser`, same password. `tests/client_2026.rs` uses them.

| file | content | what it exercises |
|---|---|---|
| `zed2026-small.zed` | `hello.txt` (17 B) | the PBKDF2 HMAC-SHA-512 derivation that version writes |
| `zed2026-big.zed` | `hello.txt`, `big.bin` (3,000,000 random bytes) | a container of three 1 MiB segments: the root digest above 1 MiB |
| `zed2026-tree.zed` | `hello.txt` and a folder of 31 files and 5 directories | the per-file seals on sizes around the 512-byte block (511, 512, 513, 1023 to 1025, 4095 to 4097), an empty file, 1 MiB, Unicode names, nested and empty directories |
| `zed2026-two-passwords.zed` | as `zed2026-big.zed` | a second password access, `alice` / `Alice-Pw-42`, added in the client |
| `zed2026-cert.zed` | `hello.txt` | a certificate access, `dave`, next to the password one |

Plaintext references: `zed2026-plain/hello.txt` and `zed2026-plain/big.bin`.

## Regenerating them

1. Build the sandbox: `tools/sandbox-setup.sh` (needs the ZED! FREE `.deb` or
   `.rpm` in `sandbox/`).
2. Copy the plaintext files into the container, start the client, and create
   the archive through its interface, driven with `tools/zed_drive.py`
   (accessibility) and `xdotool` (toolbar). `tools/README.md` explains why both
   are needed. On 2026.3.6, `tools/zed-create.sh` does all of it:

   ```sh
   podman cp tests/fixtures/zed2026-plain/hello.txt zedrecon:/work/in/hello.txt
   tools/zed-create.sh /work/out/zed2026-small.zed refuser 'ChangeMe!' /work/in/hello.txt
   ```
3. Copy the resulting `.zed` back into `tests/fixtures/`.

## Running the tests

The tests write under fixed directories of the system's temporary directory
(`oxzed-edit/`, `oxzed-cli/` and so on): two `cargo test` runs at the same
time disturb each other. Give one of them its own `TMPDIR`.
