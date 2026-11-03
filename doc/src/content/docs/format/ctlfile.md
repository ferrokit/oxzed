---
title: The _ctlfile
description: The obfuscated envelope of the global properties and the access list.
---

The `_ctlfile` carries the archive's global properties and the list of its
access entries. It is **obfuscated** with a static AES key, identical for all
archives: this is not protection, merely a way of not exposing the access list
in clear. It can be read **without a password**.

## Layout

```
┌──────────────────────────────────────────────┐
│ delimiter         16 B  0765921A2A0774534752073361719300
│ version            2 B  0200
│ IV                16 B  random
│ ciphertext         n B
│ declared length    4 B  big-endian uint32 = 18 + 16 + n
│ delimiter         16 B  0765921A2A0774534752073361719300
│ marker            16 B  "ZoneCentral (R)" + NUL
└──────────────────────────────────────────────┘
```

The declared length covers the header (delimiter + version), the IV and the
ciphertext. It locates the end of the ciphertext without scanning the blob.

## Decryption

| parameter | value |
|---|---|
| algorithm | AES-128 in CBC mode |
| key | `37F13CF81C780AF26B6A52654F794AEF` |
| IV | the 16 bytes following the version |
| end of stream | [STREAM](/format/encryption/#stream) handler |

The static key is published in the 2017 specification; it is **still valid** on
2025 archives. The resulting plaintext is a sequence of
[TLV structures](/format/tlv/).

:::tip[A free integrity check]
Had the static key changed, decryption would yield random bytes, and the first
TLV field would declare an absurd length. A `_ctlfile` that splits cleanly into
TLV therefore validates the key at the same time.
:::

## The version field

:::caution[`0200`, not `0100`]
The 2017 specification describes the opening delimiter as "followed by `0100`".
Archives produced by the 2025 client carry **`0200`**.

A reader can ignore these two bytes. A **writer** cannot: the 2025 client
**rejects** an archive marked `0100`, with the message
"*Invalid or unsupported encrypted data*".
:::

This defect surfaced when re-obfuscating a `_ctlfile` without changing anything
else: the archive became unreadable for the client, which cleared the content
and pointed at the envelope.

## Content, once decrypted

The decrypted `_ctlfile` is a sequence of top-level TLV fields:

| type | name | role |
|---|---|---|
| `80100200` | | structure version, equals 2 |
| `80110600` | `fileprops` | global properties: mode, key size, global IV |
| `80140600` | `accesslist` | access entries: passwords, certificates |
| `001b0600` | `archive_extraprops` | creating application, creation date |
| `801c0600` | | wrapped [secondary key](/format/access/#the-secondary-key), which keys the [seals](/format/integrity/) |
| `001d0600` | | three constants |

Each field is detailed in [TLV structures](/format/tlv/).
