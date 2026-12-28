---
title: Validation method
description: How each statement in this documentation was established against the official client.
---

The 2017 specification was a solid base, but years separate its archives
from those of the 2025 and 2026 clients. The rule followed here: **no constant is
invented**. Each one comes from a cited source or from an observation of the
official client, used as an **oracle**.

## The oracle

The official client is used as an oracle:

- it **produces** archives from known witness files;
- it **opens** the archives submitted to it, and its reactions (accept, warn,
  refuse, and with which message) tell us about their validity.

## The witness files

Test archives contain files chosen at the format's **boundaries**:

| witness file | what it exercises |
|---|---|
| 0 bytes | an empty plaintext gives an 8-byte stream, the zlib minimum |
| 1 byte | smallest non-empty content |
| 15, 16, 17 bytes | CTS → STREAM switch, 16 being the limit |
| 511, 512, 513 bytes | boundary of the 512-byte chunks |
| 100 KB of random data | many chunks, compression that inflates |
| 100 KB of zeros | extreme compression |
| name with spaces | non-trivial name |
| file in a subdirectory | `is_dir` and hierarchy |
| two nested directories with the same name | topological sort |

Each witness file is kept with its SHA-256 digest: the test passes if extraction
returns exactly the same bytes.

## Seven techniques

### Byte-for-byte differential

Extract an archive produced by the client, compare with the original plaintext.
This is the base criterion: any error in encryption, derivation or
decompression makes it fail.

### Re-encryption at the compressed level

Re-encrypt the decrypted stream and compare with the client's stream. The
comparison is made **before decompression**: two zlib implementations rarely
produce the same bytes, which would mask an encryption error. Our re-encryption
reproduces the client **byte for byte**.

### Solving on a known plaintext

When a decryption partly fails, the shape of the failure is informative. A name
of which only the **end** is correct is the signature of a right key with a
wrong IV. In CBC, a known plaintext and ciphertext then give the IV:

```
P₁ = AES-dec(key, C₁) ⊕ IV    ⟹    IV = AES-dec(key, C₁) ⊕ P₁
```

This is how the [per-file IV](/format/encryption/#file-names) was established.

### Mutating a real archive

Rather than building from scratch and guessing, **change a single element** of
an archive produced by the client and observe the reaction. If the archive is
still accepted, the replaced element was correct or optional.

This is what established that our access list is correct, substituting it for
the client's, with a new password, the client accepts that password, and that
removing the `801c0600` block makes the archive unopenable.

### Enumerating a hypothesis space

When a value is a digest and its inputs are all in hand, the recipe can be
searched rather than guessed. `research/seal_search.rs` crosses candidate keys
(the archive's secrets, raw and PKCS#12-derived under every identifier, salt and
iteration count the archive declares) with candidate messages and constructions,
and keeps only what reproduces the client's bytes **exactly, on every fixture**.

A 32-byte match is not a coincidence, which makes this the one technique here
whose positive results need no further confirmation. Its negative results are
weaker: they say a value is outside the space explored, nothing more, so the
tool documents that space.

This is what settled the [seal derivation](/format/integrity/). It needs only
archives the client produced.

### Going all the way through the interface

Opening an archive is not using it. The criterion had been "the client
opens it without a warning", and two defects lived behind it:

- the per-file seals were random, so the client opened oxzed's archives and
  **refused to extract** their files;
- one file in 256 had a [stream name](/format/encryption/#stream-name-of-a-file)
  two characters short, so the client **did not show it**.

Both were found the same way: have the client extract everything, and compare
with the originals, file by file. The count of files is part of the
comparison.

### Comparing two oracle archives

Have the client produce two archives that differ by a single parameter. Whatever
does not vary between them is a **constant**. An archive with three files and an
archive with one file thus revealed that several values taken for counters are
not.

## Isolate one variable at a time

:::danger[The costliest lesson]
Twice, a conclusion was drawn from a test where two defects coexisted, and
the effect of one was attributed to the other. A third time, an archive was
declared "open" when only the password dialog had been seen.

Each time, the correction came from redoing the test with **a single variable**
and going **all the way** through opening.
:::

## Level of evidence for each result

| result | level |
|---|---|
| extraction of client archives | byte-for-byte identical, on four archives of 2025.1.14 and five of 2026.3.6, a 37-entry tree with Unicode names among them |
| re-encryption | byte-for-byte identical to the client's streams |
| AES-128 | validated in both directions |
| AES-256 | written by oxzed, opened and **extracted byte for byte** by 2026.3.6; no AES-256 archive from an official client |
| PKCS#12 SHA-256 and PBKDF2 HMAC-SHA-512 | both read from the client's archives, both written and accepted by 2026.3.6 |
| archives created by oxzed | **accepted by the client with no alteration warning**, reproduced, with an untouched client archive as control in the same session |
| files of archives created by oxzed | **extracted by 2026.3.6, byte for byte**: 27 boundary files in four key and derivation combinations, 250 files, a 20 MB file |
| `_seals` derivation | reproduces the client's digests on four archives |
| seal stream layout | reproduced byte for byte, root digest excepted |
| seal stream root digest | reproduced, and verified on four archives of 2025.1.14 and, in 1 MiB segments, on those of 2026.3.6 |
| per-file seals | reproduce both values on 38 files of five archives of 2026.3.6; not re-verified on 2025.1.14 |
| stream names | thirty characters whatever the identifier: shown by 2026.3.6 on two archives differing by the name alone |
| scope of the alteration check | the **physical file**: single-byte changes in dead space trigger it |
| read-write | exercised in 2026.3.6 on an oxzed archive: add a file, add a user, delete, rename, then read back by oxzed under both accesses |
| several password accesses | two, written by 2026.3.6, each opens in oxzed |
| archives modified by oxzed | `add`, `rm`, `add-user`: **accepted by 2026.3.6 with no alteration warning** and extracted byte for byte, each alone on an archive of that client, all three on one of oxzed; the added user opens it in the client, as second and as third access. `rm-user` and `passwd`: accepted the same way, with the new password, an archive left to a non-administrator user included. Not checked on 2025.1.14 |
| RSA certificate access | wrapping identified on one archive of 2026.3.6, RSA-OAEP with SHA-256; not implemented in oxzed |
| STREAM mode (103) | 2017 test vectors; never observed on a real archive |
| SHA-1 (`pkcs12_hashfunc` = 21) | 2017 test vectors; never observed on a real archive |
