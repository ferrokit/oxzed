---
title: Sources
description: The references this documentation rests on, and what each one contributed.
---

## 2017 reverse engineering

### Format specification, Sylvain Beucler

**".zed archive file format"**, Sylvain Beucler, 2017.
[beuc.net/zed](https://www.beuc.net/zed/), copy in the repository:
`references/zed.md`.

Permissive licence: copying and distribution allowed, with or without
modification, provided the copyright notice is preserved.

The foundation of all this work. It describes the container, the metadata
stream, the `_ctlfile` obfuscation, the TLV format, the PKCS#12 derivation, the
STREAM and CTS modes, chunking and stream naming. All its cryptographic
constants are **still valid** in 2025. It diverges on
[seven points](/format/divergences/).

### Reference extractor, Loïc Dachary

**zedie**, *".zed independent extractor"*, Loïc Dachary, 2017, written from the
specification above. Licence **GPL v3 or later**. It is **not redistributed
here**: oxzed is under the MIT licence, and shipping a GPL file alongside it
would create a licensing question for every reader for no benefit. The file is
referenced from Beucler's page, linked above.

Its **test vectors** (PKCS#12, STREAM, CTS, chunk IV) were used to validate
each primitive independently. It also shortens stream names where the
specification's prose says nothing, by stripping trailing zero bytes; that
turned out to be [one byte too eager](/format/encryption/#stream-name-of-a-file).

:::caution[Inoperative on 2025 archives]
`zedie.py` hard-codes the OLEPS indices (3 and 4, instead of 4 and 5) and uses
`files_iv` without diversifying it per file. It decrypts no archive produced by
the 2025 or 2026 client. Its test vectors, however, remain correct.
:::

## Standards

| reference | subject |
|---|---|
| [**RFC 7292**, appendix B](https://tools.ietf.org/html/rfc7292#appendix-B) | PKCS#12 key derivation from a password |
| [**NIST SP 800-38A**](http://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf) | CBC mode |
| [**NIST SP 800-38A, addendum**](http://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a-add.pdf) | ciphertext stealing, CBC-CS3 variant |
| [**RFC 2104**](https://tools.ietf.org/html/rfc2104) | HMAC, which keys the integrity seals |
| [**RFC 4231**](https://tools.ietf.org/html/rfc4231) | HMAC-SHA-256 test vectors |
| [**RFC 5652**, §6.3](https://tools.ietf.org/html/rfc5652#section-6.3) | PKCS#7 padding |
| [**RFC 1950**](https://www.ietf.org/rfc/rfc1950.txt) | zlib format |
| [**MS-CFB**](https://msdn.microsoft.com/en-us/library/dd942138.aspx) | *Compound File Binary* container |
| [**MS-OLEPS**](https://msdn.microsoft.com/en-us/library/dd942421.aspx) | *OLE Property Set*, properties and dictionary |
| [**FILETIME**](https://msdn.microsoft.com/en-us/library/windows/desktop/ms724284%28v%3Dvs.85%29.aspx) | Windows date representation |

## The official client

The observations in this documentation come from two versions of the free
client:

| edition | version | package |
|---|---|---|
| ZED! FREE | 2025.1, build 14 | `ZEDFREE-2025.1.14.Ubuntu22.04.amd64.deb` |
| ZED! FREE | 2026.3, build 6 | `ZEDFREE-2026.3.6.RockyLinux9.amd64.rpm` |

Publisher: Prim'X Technologies,
[zedencrypt.com](https://www.zedencrypt.com) ·
[primx.eu](https://www.primx.eu/en/encryption-software/zed-en/).

The package is proprietary and is not redistributed with this project.

## Other published work

The format has been studied and implemented by others, independently of
oxzed. No code of theirs is used here; they are cited because what they
publish and what oxzed implements agree.

- **"Zed-Files : aux frontières du réel"**, Camille Mougey (ANSSI),
  [SSTIC 2024](https://www.sstic.org/media/SSTIC2024/SSTIC-actes/zed-files__aux_frontires_du_rel/SSTIC2024-Article-zed-files__aux_frontires_du_rel-mougey_GIwCgVf.pdf), in French. A study of ZED! and ZoneCentral by static
  and dynamic analysis of the software. Its figure 11 summarises a `.zed`
  file: the `_seals` property with a SHA-256 and an HMAC-SHA-256 for the
  `_ctlfile` and the `_catalog`, the HMAC key held in the `_ctlfile`, and an
  HMAC-SHA-256 for each file.
  The paper also reports the vulnerabilities found and their correction by
  the publisher.
- [go-fde/zed](https://github.com/go-fde/zed), in Go, under the BSD-3-Clause
  licence: reads and writes archives. Its README describes the computation of
  the integrity seals, the root digest and the two values each file carries,
  as oxzed implements them.
- [stefanopradella/dezed](https://github.com/stefanopradella/dezed), in C++,
  under the GPL-3.0-or-later licence: reads and extracts archives.

## The diagnostic tools

Research programs and tools in the repository, kept because they are how several
results were obtained and the way to re-obtain or extend them:

| tool | role |
|---|---|
| `research/seal_check.rs` | recomputes an archive's root digest and compares it with the stored one |
| `research/reseal.rs` | patches bytes of an archive and reseals it, so the client's reaction can be attributed to the patch and not to a broken seal |
| `research/tlv_tree.rs` | prints the TLV tree of the `_ctlfile` and the `_catalog` |
| `research/rebuild.rs` | rebuilds an archive applying **one** mutation at a time, so the client's reaction can be attributed to that single change |
| `research/seal_search.rs` | enumerates a space of keys, messages and constructions against the fixtures; this is what settled the [seal derivation](/format/integrity/), and it documents the space its negative results are bounded by |

## Libraries

The `oxzed` tool relies on reference implementations rather than rewriting
primitives:

| crate | role |
|---|---|
| `cfb` | MS-CFB reading and writing |
| `aes`, `cbc` | AES and CBC (RustCrypto) |
| `sha1`, `sha2`, `md-5` | hash functions (RustCrypto) |
| `flate2` | zlib |
| `zeroize` | wiping secrets from memory |
| `getrandom` | random bytes from the system, for keys, salts and IVs |
| `hex`, `thiserror` | hexadecimal names, error messages |

Only the STREAM and CTS end-of-stream handlers, the PKCS#12 and PBKDF2
derivations, HMAC and the OLEPS format are implemented in the project.
