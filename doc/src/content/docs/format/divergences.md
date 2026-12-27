---
title: Differences from the 2017 specification
description: What changed between the 2017 reverse engineering and archives produced in 2025, and how each difference was established.
---

[Sylvain Beucler's specification](/sources/) remains reliable on the essentials:
MS-CFB container, metadata stream, `_ctlfile` obfuscation with a static key,
PKCS#12 derivation, STREAM and CTS modes, 512-byte chunks. All these constants
are **unchanged** in 2025.

It diverges on seven points. None was assumed: each was established against the
official client, ZED! FREE 2025.1.14 first, then 2026.3.6. The "2025" column
below holds for both.

## 1. IV diversified per file

| 2017 | 2025 |
|---|---|
| all names and contents use `files_iv` | each entry uses `files_iv ⊕ file_id` |

**Consequence**: a reader faithful to the specification decrypts the end of each
name and produces noise on the first block. The `zedie.py` extractor decrypts no
2025 archive at all.

**Established by** solving for the IV on a known plaintext: XORing the required
IV with `files_iv` reproduced exactly each file's `file_id`. Then validated by
byte-for-byte identical extraction. [Details](/format/encryption/#file-names)

## 2. OLEPS property indices

| 2017 | 2025 |
|---|---|
| `_ctlfile` = 3, `_catalog` = 4 | `_ctlfile` = 4, `_catalog` = 5, `_seals` = 6 |

**Consequence**: a reader that hard-codes the indices reads the wrong
properties. This is the case of `zedie.py`.

**Established by** reading the OLEPS dictionary of archives produced by the
client. [Details](/format/metadata/#the-index-trap)

## 3. `_ctlfile` version

| 2017 | 2025 |
|---|---|
| delimiter followed by `0100` | delimiter followed by `0200` |

**Consequence**: no effect when reading. When writing, the client **rejects**
an archive marked `0100`.

**Established by** re-obfuscating a real `_ctlfile` with no other change: the
archive became unreadable; the client accepts it again with `0200`.
[Details](/format/ctlfile/#the-version-field)

## 4. Size of `is_dir`

| 2017 | 2025 |
|---|---|
| `uint32be`, 4 bytes | **1 byte** |

**Consequence**: a strict reader rejects any archive containing a directory.

**Established by** a test archive containing a subdirectory. Consistent with the
[third-byte convention](/format/tlv/#the-third-byte-convention): type
`80320100` ends with `01`, like `priv1`, which the specification correctly
describes as one byte.

## 5. `login_md5` mandatory

| 2017 | 2025 |
|---|---|
| presented as a lookup index | **required** |

**Consequence**: a writer that omits it produces an archive rejected before the
password is even requested.

**Established by** comparing two archives differing only by this field. Its
value (MD5 of the login in UTF-16LE) was found by comparing the possible
encodings with the one produced by the client. [Details](/format/access/#login_md5)

## 6. `_catalog` header

| 2017 | 2025 |
|---|---|
| sequence of `fileprops` | **five constant header fields**, then the `fileprops` |

**Consequence**: no effect when reading. When writing, a missing header makes
opening fail with "*Data encoding error (code 5)*".

**Established by** a field-by-field structural comparison of an archive produced
by the client and an archive produced by oxzed, then removing the header from
a real archive. [Details](/format/tlv/#the-2025-header)

## 7. Undocumented fields and blocks

The specification notes that unidentified types may exist. In 2025 they are
numerous, and several are **required**:

| element | status |
|---|---|
| `801c0600` block, wrapped secondary key | **required**: without it the archive does not open |
| constants `00f00200`, `00f10200` = 3 | **required**: otherwise "*Invalid data*" |
| `_seals` property | [reproducible](/format/integrity/): each object sealed by a SHA-256 and an HMAC-SHA-256 |
| seal stream | [fully reproduced](/format/integrity/#the-root-digest), root digest included |
| auxiliary property set (`CONTENTS`, `prop0005`) | constant per installation, copied from a reference archive |
| `80100200`, `80290200`, `807c0200`, `00f20200` | constants, emitted identically |
| `80750200` | follows the password derivation: 12 for PKCS#12 SHA-256, 43 for PBKDF2 |
| `00c80200`, `00c90200` | constant per client version; oxzed emits the 2025.1.14 values, which 2026.3.6 accepts |
| `00220300`, `80250300` | random per archive |
| `00400500`, `00410500` per entry | [reproduced](/format/integrity/#a-pair-of-seals-per-file): keyed seals of the file's content and of its stored stream; the client checks the second before extracting |

**Established by** comparing two archives produced independently by the client:
whatever does not vary between them is a constant. An archive with three files
and an archive with one file revealed that several values taken for counters are
not. [Full reference](/format/tlv/)

## What is not a difference

Two points could pass for differences and are not:

- **File stream names** are 30 hexadecimal characters, not 32: the
  specification's prose omits that only the first fifteen bytes of the
  `file_id` are encoded. The description is incomplete; the format has not
  changed. `zedie.py` fills the gap by stripping every trailing zero byte,
  which is [wrong for one identifier in 256](/format/encryption/#stream-name-of-a-file).
- **CTS as the default mode**: the specification describes both modes; the 2025
  client simply uses CTS (104) rather than STREAM (103).
