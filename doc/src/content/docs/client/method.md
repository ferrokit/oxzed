---
title: Validation method
description: How each statement in this documentation was established against the official client.
---

The 2017 specification was a solid base, but seven years separate its archives
from those of the 2025 client. The rule followed here: **no constant is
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

## Five techniques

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
searched rather than guessed. `examples/seal_search.rs` crosses candidate keys
(the archive's secrets, raw and PKCS#12-derived under every identifier, salt and
iteration count the archive declares) with candidate messages and constructions,
and keeps only what reproduces the client's bytes **exactly, on every fixture**.

A 32-byte match is not a coincidence, which makes this the one technique here
whose positive results need no further confirmation. Its negative results are
weaker: they say a value is outside the space explored, nothing more, so the
tool documents that space.

### Comparing two oracle archives

Have the client produce two archives that differ by a single parameter. Whatever
does not vary between them is a **constant**. An archive with three files and an
archive with one file thus revealed that several values taken for counters are
not.

## Level of evidence for each result

| result | level |
|---|---|
| extraction of client archives | byte-for-byte identical, on four archives |
| re-encryption | byte-for-byte identical to the client's streams |
| AES-128 | validated in both directions |
| AES-256 reading | names decrypted by the FREE client |
| AES-256 writing | round trip only: no AES-256 archive from an official client |
| archives created by oxzed | **accepted by the client with no alteration warning**, reproduced, with an untouched client archive as control in the same session |
| `_seals` derivation | reproduces the client's digests on four archives |
| seal stream layout | reproduced byte for byte, root digest excepted |
| seal stream root digest | reproduced, and verified on four archives |
| scope of the alteration check | the **physical file**: single-byte changes in dead space trigger it |
| read-write vs read-only | inferred from the absence of the alteration warning, the client's own stated trigger; no write was exercised through its interface |
| RSA certificate access | 2017 specification only, not re-validated |
| STREAM mode (103) | 2017 test vectors; never observed on a real archive |
| SHA-1 (`pkcs12_hashfunc` = 21) | 2017 test vectors; never observed on a real archive |
