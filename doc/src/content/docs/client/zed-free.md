---
title: ZED! FREE
description: The free client used as a reference, its limits and what it can read.
---

Prim'X distributes the ZED! client for Windows, macOS and Linux, as well as on
mobile. The observations in this documentation come from **ZED! FREE 2025.1,
build 14**, Ubuntu 22.04 package.

## Its limits

According to the messages displayed by the client itself:

| limit | message |
|---|---|
| **AES-128 only** | "*Encrypted containers created with ZEDFREE use encryption key AES with a 128 bits length.*" |
| **200 files** per container | "*ZEDFREE does not allow you to add more than 200 files to your encrypted container.*" |

:::note[A reader that writes]
The publisher presents ZED! FREE as a reader, "to open received .ZED files".
Build 2025.1.14 nevertheless creates containers, within the limits above. And an
archive it produces then opens **read-write**, without restriction.
:::

## Key size is not a setting

No options panel offers a key size, an encryption mode or a hash function. The
*Advanced* tab only holds the watermark, password pasting, update checking, the
work file, the inactivity timer and the file tracker. Encryption only appears
**read-only**, in a container's properties page.

The mode, hash function and iteration counts of the observed archives are
therefore those the client chooses on its own: AES-CBC-CTS, SHA-256, 100,000 and
200,000 iterations.

## It reads AES-256

The client only writes AES-128, but it must open the archives it receives,
whatever their key size. Verified: an **AES-256** archive produced by oxzed is
opened by ZED! FREE, which accepts the password and decrypts the real file
names.

This validates against the official engine the derivation truncated to 32
bytes, the wrapping of a 32-byte archive key and the encryption of names in
AES-256-CTS.

:::caution[What remains unverified for AES-256]
- File contents: since the archive opens read-only, the client does not extract
  it. Encryption of AES-256 streams is verified by round trip only.
- The exact form of an AES-256 archive **produced** by an official client,
  notably the size of the secondary key in the `801c0600` block: none could be
  observed.
:::

## Offline

The client works entirely without a network: in the sandbox, cut off from any
connection, it opens and decrypts archives normally.
