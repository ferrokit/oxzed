---
title: Content encryption
description: Unpadded AES-CBC, the STREAM and CTS end-of-stream handlers, 512-byte chunks and IV derivation.
---

File names and contents are encrypted with the **archive key** in AES-CBC,
**without padding**: the ciphertext always has exactly the size of the
plaintext. When the plaintext does not end on a 16-byte boundary, an
**end-of-stream handler** processes the last partial block.

Two handlers exist, designated by `encryption_mode`:

| code | mode | use |
|---|---|---|
| **103** | AES-CBC-STREAM | former default; still used for the `_ctlfile` |
| **104** | AES-CBC-CTS | **default of the 2025 client** |

## STREAM

Specific to the ZED! format. The last partial block is masked by the **ECB
encryption** of the last full ciphertext block:

```
full blocks   :  C₁ ... Cₖ = AES-CBC(key, IV, P₁ ... Pₖ)
partial block :  Cₖ₊₁    = Pₖ₊₁ ⊕ AES-ECB(key, Cₖ)      (truncated)
```

If the whole ciphertext is shorter than one block, the **IV** stands in for
`Cₖ`.

The mask depends only on already-encrypted data: **encryption and decryption
are the same operation** on this last block. Only the CBC part changes
direction.

The [SSTIC 2024 paper](/sources/#other-published-work) describes the same
mode under the name "AES-CBC-ZED": CBC for the first blocks, then something
close to CFB for the last one.

## CTS

Ciphertext stealing, the **CBC-CS3** variant from the NIST SP 800-38A
addendum. The last two blocks are swapped and the last one truncated, so that
the ciphertext keeps the size of the plaintext.

:::caution[CTS needs at least 17 bytes]
Below that, CTS is impossible: it needs at least one full block plus one byte.
The format then falls back to **STREAM**, including for **exactly 16 bytes**,
the boundary is therefore `≤ 16 → STREAM`, `> 16 → CTS`.

This fallback applies whatever the declared mode, to names as well as to each
content chunk.
:::

## File names

The real name is encoded in **UTF-16LE**, then encrypted with the archive key
and a **per-entry IV**:

```
IV_entry = files_iv ⊕ file_id
```

:::danger[The 2017 specification is wrong on this point]
It states that all names and contents share the same IV, `files_iv`. On 2025
archives, the IV is **diversified per file**. A reader that uses `files_iv` as
is correctly decrypts the **end** of each name and produces noise on the first
block: the exact signature of a right key with a wrong IV.

This is what makes the reference extractor `zedie.py` inoperative on recent
archives.
:::

The IV was established by solving for it: in CBC, `P₁ = AES-dec(key, C₁) ⊕ IV`,
so a known plaintext and ciphertext give the IV. XORing the result with
`files_iv` reproduced the `file_id`, byte for byte, for each of the files.

## File contents

1. The plaintext is **zlib-compressed** (RFC 1950), as a single stream.
2. The compressed stream is split into **512-byte chunks**; the last one may be
   shorter.
3. Each chunk `n` is encrypted **independently**, with its own IV:

```
IV_chunk(n) = AES-ECB(key, IV_entry ⊕ (n as little-endian uint64 ‖ 8 zero bytes))
```

4. Each chunk applies the end-of-stream handler, with the fallback to STREAM for
   chunks of 16 bytes or less.

The zlib stream crosses chunk boundaries: **decrypt everything, then decompress
continuously**, never chunk by chunk.

:::note[An empty file still produces a stream]
The smallest zlib stream is 8 bytes. A 0-byte file therefore yields an 8-byte
encrypted stream, handled by STREAM.
:::

## Stream name of a file

The MS-CFB stream holding a file takes its name from the `file_id`:

1. **reorder** the 16 bytes as `3 2 1 0 5 4 7 6 8 9 10 11 12 13 14 15`;
2. keep the **first fifteen**;
3. encode in **upper-case hexadecimal**.

```
file_id      F7 14 C0 93 27 64 26 47 99 1F F5 0D 45 52 FB 00
reordered    93 C0 14 F7 64 27 47 26 99 1F F5 0D 45 52 FB 00
stream name  93C014F764274726991FF50D4552FB
```

The name is always **30 characters**, one under the 31-character limit of
MS-CFB entry names. The sixteenth byte of a `file_id` is zero in every archive
observed, and takes no part.

:::danger[Fifteen bytes, not "trailing zeros stripped"]
The specification's prose gives no rule; `zedie.py` strips **every** trailing
zero byte. The two agree unless the fifteenth byte is zero as well, one
identifier in 256, and there they do not:

```
file_id      72 3E 38 1B AF CA F0 95 A7 94 AA B4 EC C7 00 00
client       1B383E72CAAF95F0A794AAB4ECC700      30 characters
zedie.py     1B383E72CAAF95F0A794AAB4ECC7        28 characters
```

ZED! FREE 2026.3.6 looks for the 30-character name only. Given the shorter
one, it opens the archive without a word and **does not show the file**.
Established on two archives differing by that name alone: the file is listed
and extracted under the first, absent under the second.

oxzed first wrote the shorter name, so about one file in 256 of the archives
it created was invisible to the client. It now writes thirty
characters, and still reads the shorter name as a fallback.
:::

## What the format does not protect

- **Sizes**: `file_size` is in clear in the catalog, and the size of the
  encrypted stream betrays that of the compressed stream.
- **Content identity across archives** is not revealed: two identical files
  have different `file_id`s, hence different IVs, hence different ciphertexts,
  including within the same archive.
- **Integrity**: CBC does not authenticate. That is the role of the
  [seals](/format/integrity/), which are a separate mechanism.
- **A short stream in STREAM mode is malleable**: under 16 bytes, the whole
  stream is the plaintext XORed with a mask that depends on the key and the
  IV alone. Flipping a bit of the ciphertext flips the same bit of the
  compressed content, as the
  [SSTIC 2024 paper](/sources/#other-published-work) points out. The
  [per-file seal](/format/integrity/#a-pair-of-seals-per-file) is what the
  client opposes to that.
