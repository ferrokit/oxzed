---
title: TLV structures
description: The Type-Length-Value format and a reference of every observed field.
---

The decrypted `_ctlfile`, the `_catalog` and `_seals` are sequences of
**TLV** (*Type-Length-Value*) fields:

| part | size | encoding |
|---|---|---|
| type | 4 bytes | opaque, written in hexadecimal |
| length | 4 bytes | **big-endian** integer |
| value | *length* bytes | depends on the type |

A value can itself be a sequence of TLV fields: that is how nested structures
are built. The same type can repeat within a structure to form a list: this is
the case of `fileprops` in the `_catalog`.

Types are **4-byte identifiers**, not integers: the notation `80110600` denotes
the bytes `80 11 06 00`. Several start with `00`, which makes any numeric
conversion a source of confusion.

## The third-byte convention

On every observed field, the third byte of the type announces the value's
encoding:

| 3rd byte | encoding | examples |
|---|---|---|
| `01` | one byte | `priv1`, `is_dir` |
| `02` | 4-byte big-endian integer | `encryption_mode`, `pbe_iter` |
| `03` | 16 raw bytes, digest or identifier | `login_md5`, `00220300` |
| `04` | UTF-16LE string | `login`, `archive_pathname` |
| `05` | byte sequence of any length | `files_iv`, `file_size`, dates, digests |
| `06` | nested TLV structure | `fileprops`, `accesslist` |

:::note[An observed convention, not a documented one]
This rule appears nowhere in the 2017 specification. It holds for every field
encountered, and it exposed an error in the specification: `is_dir`, of type
`80320100`, is given there as 4 bytes, whereas its `01` designates a single
byte, which 2025 archives confirm.
:::

## Legend

In the tables below:

- **spec**: documented by the 2017 specification;
- **2025**: absent from the specification, observed on 2025 archives;
- **constant**: same value on every observed archive, whatever the content.

## `_ctlfile`

### Top level

| type | name | value | origin |
|---|---|---|---|
| `80100200` | | 2 | 2025, constant |
| `80110600` | `fileprops` | structure | spec |
| `80140600` | `accesslist` | structure | spec |
| `001b0600` | `archive_extraprops` | structure, optional | spec |
| `801c0600` | | structure: secondary key | 2025 |
| `001d0600` | | structure: constants | 2025 |

### `fileprops`, global properties

| type | name | value | origin |
|---|---|---|---|
| `00220300` | | 16 bytes, random per archive | 2025 |
| `00230400` | `archive_pathname` | initial name; `(none)` in the 2025 and 2026 archives. Earlier versions stored the full original path, in clear (CVE-2023-50439, [SSTIC 2024](/sources/#other-published-work)) | spec |
| `80250300` | | 16 bytes, random per archive | 2025 |
| `80270200` | `encryption_mode` | **103** STREAM, **104** CTS | spec |
| `80260200` | `encryption_strength` | key size **in bytes**: 16 or 32 | spec |
| `80280500` | `files_iv` | global IV, 16 bytes | spec |
| `80290200` | | 6 | 2025, constant |

The 2025 client produces archives in mode **104** (CTS) by default. The field
order puts `encryption_mode` before `encryption_strength`.

### `archive_extraprops`

| type | name | value | origin |
|---|---|---|---|
| `00c00400` | `archive_createdwith` | application identifier, see below | spec |
| `00c40500` | `archive_creationtime` | FILETIME | spec |
| `00c80200` | | `d687e9dc` in 2025.1.14, `148a446c` in 2026.3.6 | constant per client version |
| `00c90200` | | `0x678` (1656) in 2025.1.14, `0xc09` (3081) in 2026.3.6 | constant per client version |

#### The application identifier

`archive_createdwith` is a text shaped like a GUID. The client shows what it
reads there on the "Created by" line of its Properties window, as a product
name and a version. The layout below comes from the identifiers that are
published and from archives that differ by this field alone, opened in
ZED! FREE 2026.3.6.

| group | example | carries |
|---|---|---|
| 1 | `00000014` | the build number, written in decimal digits |
| 2, all but the last digit | `A81` | the version, in one of two layouts, see below |
| 2, last digit | `0` | the edition |
| 3 | `3CA8` | the product |
| 4 | `8868` | not read by the client; `8868` in every published identifier |
| 5 | `36F59DEFD14D` | constant; any other value is not recognised |

**Version.** When the first five bits of group 2 are 16 or more, they are a
year counted from 2004 and the next seven bits are the release within that
year: `A81` is 2025.1, `B03` is 2026.3. The build is then not shown. Below 16,
the first hexadecimal digit is the major version and the next two the minor,
and the build follows: `100` with build `188` reads 1.0.188.

**Edition**, last digit of group 2:

| digit | shown after the product name |
|---|---|
| `0`, `1` | nothing |
| `2`, `3` | `PRO` |
| `4`, `5` | `SERVER EDITION` |
| `6`, `7` | `GUEST` |
| `8` to `B` | not recognised |
| `C`, `E` | `TRIAL` |
| `D`, `F` | `LIMITED EDITION` |

**Product**, group 3:

| group 3 | name shown |
|---|---|
| `2CA8` | ZEDPRO |
| `3CA8` | ZEDFREE |
| `4CA8` | ZONECENTRAL |
| `5CA8` | ZED! LIMITED EDITION |
| `6CA8` | ZoneExpress! |
| `7CA8` | ZED! |
| `8CA8` | ZEDMAIL |
| `ECA8` | ORIZON |
| `FCA8` | ZONEPOINT |
| `4DA8` | CRYHOD |
| `5DA8` | CRYHOD TO GO |
| `5EA8` | ZedMail Reader Plugin for OWA |

No other value of the first two digits is recognised: all 256 were tried.
The last two, `A8` in every published identifier, were varied three times
only, none of them recognised.

**Identifiers seen in archives or published as such:**

| identifier | written by | source |
|---|---|---|
| `{00000188-1000-3CA8-8868-36F59DEFD14D}` | Zed! Free 1.0.188 | the 2017 specification |
| `{00000018-A040-3CA8-8868-36F59DEFD14D}` | ZED! Free 2024.4 | [go-fde/zed](/sources/#other-published-work) |
| `{00000014-A810-3CA8-8868-36F59DEFD14D}` | ZED! FREE 2025.1.14 | its archives |
| `{00000006-B030-3CA8-8868-36F59DEFD14D}` | ZED! FREE 2026.3.6 | its archives, and go-fde/zed |

**What the client does with it.** No value changes whether the archive opens:
every one tried was accepted without a message. Only the Properties window
differs.

| value | "Created by" | creation date and encryption |
|---|---|---|
| a recognised identifier | product, edition and version | shown |
| empty, or the field absent | `Not available` | shown |
| anything else | blank | blank |

The client keeps the field as it found it when it modifies an archive.

oxzed leaves the field out unless `create` is given `--created-with`: it is
none of these products. `oxzed list` prints the field with the name above when
the identifier is one the client knows.

### `accesslist`

A list of `passworduser` (`80610600`) and `rsauser` (`80620600`) entries. See
[Access and keys](/format/access/) for their use.

**Common fields**

| type | name | value | origin |
|---|---|---|---|
| `80710400` | `login` | user name | spec |
| `80720300` | `login_md5` | MD5 of the login in UTF-16LE, **mandatory** | spec |
| `807e0100` | `priv1` | 1 if administrator | spec |
| `00830200` | `priv2` | 2 administrator, 5 mandatory | spec |
| `80740500` | `files_key_ciphertext` | encrypted archive key | spec |
| `00840500` | `user_creationtime` | FILETIME | spec |

**Specific to `passworduser`**

| type | name | value | origin |
|---|---|---|---|
| `80750200` | | 12 beside `pkcs12_hashfunc` 22, 43 beside 43 | 2025 and 2026 |
| `80760500` | `pbe_salt` | 8 bytes | spec |
| `80770200` | `pbe_iter` | 100,000 | spec |
| `80780200` | `pkcs12_hashfunc` | **21** PKCS#12 SHA-1, **22** PKCS#12 SHA-256, **43** [PBKDF2 HMAC-SHA-512](/format/access/#pbkdf2-derivation) | spec, 2026 for 43 |
| `80790500` | `pba_checksum` | 8 bytes | spec |
| `807a0500` | `pba_salt` | 8 bytes | spec |
| `807b0200` | `pba_iter` | 200,000 | spec |
| `807c0200` | | 102 | 2025, constant |

**Specific to `rsauser`**

| type | name | value | origin |
|---|---|---|---|
| `807d0500` | `certificate` | X.509 certificate in DER | spec |

### `801c0600`, secondary key

| type | value |
|---|---|
| `00e00500` | wrapped key: 16 bytes + 16 bytes of PKCS#7 padding, i.e. 32 |
| `00e10200` | 102: same code as in `807c0200` |
| `00e20500` | IV of the wrapping, 16 bytes |
| `00e30300` | 16 bytes, opaque, see below |
| `00e40200` | size of the wrapped key: 16 |

The key this block wraps is what [seals the archive](/format/integrity/); that
is its only identified use, and it is why removing the block makes the archive
unopenable.

`00e30300` stays opaque, and it does not matter: it sits inside the
`_ctlfile`, which the seal pair `80120500`/`80130500` covers, so the client has
no separate check on it. oxzed writes random bytes there and the client accepts
the archive. An earlier analysis concluded otherwise, from an archive mutated
without recomputing the seals: the warning came from the seal, not the field.

See [the secondary key](/format/access/#the-secondary-key).

### `001d0600`, constants

| type | value |
|---|---|
| `00f00200` | 3 |
| `00f10200` | 3 |
| `00f20200` | 52 |

:::caution[Not counters]
`00f00200` and `00f10200` equal 3 on an archive with three files. They also
equal 3 on an archive with a single file. They are constants: writing the
number of files there makes the client reject the archive, right after the
password, with "*Invalid data*".
:::

## `_catalog`

### The 2025 header

The specification describes the `_catalog` as a plain sequence of `fileprops`.
In 2025 it starts with **five header fields**, all constant:

| type | value |
|---|---|
| `80100200` | 2 |
| `00120100` | 1 |
| `00130100` | 0 |
| `00140200` | 3 |
| `00150100` | 1 |

:::danger[Mandatory]
Without this header, the client accepts the password, reports an alteration,
then fails while reading the catalog: "*Data encoding error (code 5)*". The
value 3 of `00140200` is identical on archives holding three files and one: it
is not a counter either.
:::

### `fileprops`: one entry per file or directory

| type | name | value | origin |
|---|---|---|---|
| `80300500` | `file_id` | 16 bytes; last byte zero | spec |
| `00370500` | `parent_directory_id` | parent's `file_id`; 16 zeros at the root | spec |
| `80310400` | `filename_halfanon` | half-anonymized name, **in clear** | spec |
| `80330500` | `file_size` | plaintext size, **little-endian**, 8 bytes | spec |
| `80340500` | `file_creationtime` | FILETIME | spec |
| `80350500` | `file_lastwritetime` | FILETIME | spec |
| `80360500` | `file_lastaccesstime` | FILETIME | spec |
| `00380500` | `filename_ciphertext` | encrypted real name | spec |
| `80320100` | `is_dir` | **1 byte**, 1 if directory | spec, size corrected |
| `00390500` | | 1 byte, 0 | 2025 |
| `00400500` | | [seal](/format/integrity/#a-pair-of-seals-per-file) of the content, 32 bytes | 2025 |
| `00410500` | | seal of the stream as stored, 32 bytes | 2025 |

4-byte integers are big-endian, but `file_size` is **little-endian**: this is
not an error in the specification, it is the format.

Dates are Windows **FILETIME** values: 100-nanosecond intervals since
1 January 1601, on 8 little-endian bytes.

`00400500` and `00410500` are the file's two **seals**, keyed digests of its
content and of its stored stream: see
[integrity](/format/integrity/#a-pair-of-seals-per-file). They are absent from
directory entries.

### Rebuilding the hierarchy

An entry is at the root if its `parent_directory_id` is zero; otherwise it is in
the directory whose `file_id` matches.

:::caution[Entries are not in order]
The catalog does not guarantee that a directory precedes its children. A
subdirectory may appear before its parent. Extraction needs a **topological
sort**, sorting "directories first" is not enough as soon as there are two
levels.

A robust reader must also detect orphan entries (non-existent parent) and
cycles, which a malformed archive may contain.
:::

## `_seals`

| type | value |
|---|---|
| `80100200` | 1 |
| `80110200` | 3, algorithm identifier |
| `80120500` | SHA-256 of the `_ctlfile` blob |
| `80130500` | HMAC-SHA-256(secondary key, `80120500`) |
| `80140500` | SHA-256 of the `_catalog` blob |
| `80150500` | HMAC-SHA-256(secondary key, `80140500`) |
| `00160500` | SHA-256 of the `prop0005` stream |
| `00170500` | HMAC-SHA-256(secondary key, `00160500`) |

The three pairs seal the three metadata objects. What seals the **container** is
a separate stream, below.

## `~zedCFSTG_PGI_SEAL_STREAM`

Not an OLEPS property but a stream at the container's root, 8,192 bytes of which
**148 are used**; the rest is zero padding. It is the only structure in the
format preceded by a header, and the only one whose integers are
**little-endian**:

| offset | size | value |
|---|---|---|
| 0 | 4 | 1, number of records, little-endian |
| 4 | 4 | 140, length of the TLV that follows, little-endian |

Then ordinary big-endian TLV:

| type | value |
|---|---|
| `80100200` | 1, version |
| `80110500` | FILETIME, 8 bytes, creation date |
| `80120600` | parameters: `80210200` = 1, `80220200` = `0x00100000` (1 MiB), `80230200` = 2 |
| `80130600` | records: `80100200` = 1, then `80120600` { `80300500` = 32-byte root digest } |

`80220200` is a **segment size**: the container is hashed in 1 MiB segments,
whose hashes feed the single root digest. The stream carries exactly one,
whatever the container's size.

The root digest covers the whole file, its own payload masked, see
[the root digest](/format/integrity/#the-root-digest). Note that `80300500` is
also the `file_id` type in the `_catalog`: types are scoped by their parent
block, not global.

See [Integrity seals](/format/integrity/).
