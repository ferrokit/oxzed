---
title: ZED! FREE
description: The free client used as a reference, its two versions, its limits and what it can read.
---

Prim'X distributes the ZED! client for Windows, macOS and Linux, as well as on
mobile. The observations in this documentation come from two builds of the
free Linux edition:

| version | package | password derivation it writes |
|---|---|---|
| **ZED! FREE 2025.1.14** | Ubuntu 22.04 `.deb` | PKCS#12 over SHA-256 |
| **ZED! FREE 2026.3.6** | Rocky Linux 9 `.rpm` | PBKDF2 with HMAC-SHA-512 |

The 2026 build reads what the 2025 one writes. Apart from the
[password derivation](/format/access/#password-access) and two
[per-version constants](/format/tlv/), their archives have the same layout.
No older build and no paid edition could be observed.

## Its limits

According to the messages displayed by the client itself:

| limit | message |
|---|---|
| **AES-128 only** | "*Encrypted containers created with ZEDFREE use encryption key AES with a 128 bits length.*" |
| **200 files** per container | "*ZEDFREE does not allow you to add more than 200 files to your encrypted container.*" |
| **two access entries** per container | "*Maximum access number reached*", on adding a third in 2026.3.6 |

These limit what the free client **writes**, not what it reads: it opens an
AES-256 archive, it lists and extracts an archive of 250 files created by
oxzed, and it opens an archive with three accesses, under the third.

An access entry is a password or an RSA certificate. The client refuses a
certificate that is its own authority ("*Certificate is an Authority
Certificate*"); one issued by an authority is accepted.

:::note[A reader that writes]
The publisher presents ZED! FREE as a reader, "to open received .ZED files".
Both builds nevertheless create containers, within the limits above. An
archive the client produced, or one `oxzed create` produced, then opens
**read-write**: in 2026.3.6, adding a file, adding a user, deleting and renaming
all work on an oxzed archive, and oxzed reads the result back.
:::

## Key size is not a setting

No options panel offers a key size, an encryption mode or a hash function. The
*Advanced* tab only holds the watermark, password pasting, update checking, the
work file, the inactivity timer and the file tracker. Encryption only appears
**read-only**, in a container's properties page.

The mode, hash function and iteration counts of the observed archives are
therefore those the client chooses on its own: AES-CBC-CTS, 100,000 and 200,000
iterations, SHA-256 in 2025 and SHA-512 in 2026.

## It reads AES-256

The client only writes AES-128, but it must open the archives it receives,
whatever their key size. Verified on 2026.3.6: an **AES-256** archive produced
by oxzed, under either password derivation, is opened without a warning and its
files are **extracted byte for byte**, across the sizes where the format
changes behaviour.

This validates against the official client the derivation at 32 bytes, the
wrapping of a 32-byte archive key, and the encryption of names and contents in
AES-256.

:::caution[What remains unverified for AES-256]
The exact form of an AES-256 archive **produced** by an official client,
notably the size of the secondary key in the `801c0600` block: none could be
observed.
:::

## Offline

The client works entirely without a network: in the sandbox, cut off from any
connection, it opens and decrypts archives normally.
