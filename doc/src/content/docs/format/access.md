---
title: Access and keys
description: How a password or a certificate gives access to the archive key.
---

Each entry of the access list holds a copy of the **archive key**, encrypted
for that entry in `files_key_ciphertext`. Opening the archive means recovering
the key that decrypts this copy.

## Password access

Two derivations exist, PKCS#12 and PBKDF2, under three codes of
`pkcs12_hashfunc`:

| code | derivation | written by |
|---|---|---|
| **21** | PKCS#12 over SHA-1 | the 2017 specification |
| **22** | PKCS#12 over SHA-256 | ZED! FREE 2025.1.14 |
| **43** | PBKDF2 with HMAC-SHA-512 | ZED! FREE 2026.3.6 |

The 2026 client still reads code 22. Codes 22 and 43 use the same salts and
iteration counts.

### PKCS#12 derivation

Three values are derived from the password using the method of
**RFC 7292, appendix B** (PKCS#12). They differ by an identifier byte, `ID`:

| ID | use | size | salt | iterations |
|---|---|---|---|---|
| **3** | verifier (PBA) | 8 bytes | `pba_salt` | `pba_iter`: 200,000 |
| **2** | IV | 16 bytes | `pbe_salt` | `pbe_iter`: 100,000 |
| **1** | user key | 32 bytes | `pbe_salt` | `pbe_iter`: 100,000 |

The hash function is given by `pkcs12_hashfunc`: **21** for SHA-1, **22** for
SHA-256. The 2025 client uses SHA-256; so does `oxzed create` by default, and
the 2026 client still reads it.

:::caution[This is not PBKDF2]
The PKCS#12 appendix B method is **incompatible** with PKCS#5 / PBKDF2, and
does not use HMAC.
:::

:::caution[The password is UTF-16BE]
The RFC requires the password to be encoded in **big-endian UTF-16**, followed
by a null character. The rest of the format is UTF-16LE: this is a classic
mistake.
:::

### PBKDF2 derivation

Code **43** is plain **PBKDF2 (RFC 8018) with HMAC-SHA-512**, and everything
the two cautions above say is reversed: it does use HMAC, and the password goes
in as **UTF-8**, with no terminator.

PBKDF2 has no identifier byte. The verifier is told apart from the key by its
salt, and the IV follows the key in the same output:

| use | derivation | bytes taken |
|---|---|---|
| verifier (PBA) | `PBKDF2(password, pba_salt, pba_iter)` | the first 8 |
| user key | `PBKDF2(password, pbe_salt, pbe_iter)` | the first 16 (AES-128) or 32 (AES-256) |
| IV | the same output | the 16 after the key |

In the access entry, the field `80750200` is 43 as well, where it is 12 beside
code 22.

:::note[How it was found]
An archive created in ZED! FREE 2026.3.6 could not be opened: code 43 was
unknown. With the password known, the 8-byte verifier was tried against the
PKCS#12 method and PBKDF2 over a dozen hash functions and six password
encodings: only PBKDF2-HMAC-SHA-512 over UTF-8 produces it. The key was then
located by the PKCS#7 padding of the decrypted archive key, and the IV by
trying every 16-byte window of the output until the archive key decrypted the
file names: offset 16 on an AES-128 archive, and nowhere else.

That the IV follows the key, rather than sitting at offset 16, was settled in
AES-256, which the free client cannot write but can read: it opens an oxzed
archive built with the IV at offset 32.
:::

### Opening the archive

1. **Check the password.** Derive 8 bytes with `ID = 3` and compare with
   `pba_checksum`. This verifier distinguishes a wrong password from a corrupted
   archive, instead of letting decryption produce incoherent bytes.
2. **Derive the IV and the user key** with `ID = 2` and `ID = 1`.
3. **Truncate** the 32-byte user key to `encryption_strength`: 16 for AES-128,
   32 for AES-256.
4. **Decrypt** `files_key_ciphertext` in AES-CBC with this key and this IV.
5. **Remove the PKCS#7 padding.** This is the only place in the format where
   padding is used. The result is the archive key.

Invalid padding in step 5 signals a wrong key; in practice the verifier of step
1 will have caught it first.

### `login_md5`

Each access entry carries `login_md5`, the **MD5 of the user name encoded in
UTF-16LE**, without a trailing null character. Established by comparing the
possible encodings with the value produced by the client.

:::danger[Mandatory]
The specification presents it as an index used to look up a user name. It is in
fact **required**: without it, the client rejects the archive before even asking
for the password.
:::

### Privileges

| field | value |
|---|---|
| `priv1` | 1: administrator |
| `priv2` | 2: administrator; 5: **mandatory** access entry |

A mandatory access entry cannot be removed. This is the mechanism behind
corporate **recovery keys**: an RSA key added automatically to every archive,
able to open them all.

## RSA certificate access

An `rsauser` entry (`80620600`) carries the recipient's X.509 certificate
(`certificate`, `807d0500`, in DER). The user is identified by comparing their
certificate with this one, then `files_key_ciphertext` (`80740500`) is
decrypted with the matching private key.

The 2017 specification says **RSA PKCS#1 v1.5**. ZED! FREE 2026.3.6 writes
**RSA-OAEP with SHA-256**, for the digest and for MGF1: on an archive that
client gave both a password access and a certificate access, decrypting
`80740500` that way with the certificate's private key yields exactly the
archive key the password opens. PKCS#1 v1.5 and OAEP with SHA-1 do not.

```sh
openssl pkeyutl -decrypt -inkey recipient.key -in files_key_ciphertext.bin \
    -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256
```

The entry as that client writes it, for an RSA-2048 certificate:

| tag | content |
|---|---|
| `80710400` | login, taken from the certificate's common name |
| `80720300` | 16 bytes, as in a password entry |
| `80740500` | the archive key under RSA-OAEP, 256 bytes |
| `807c0200` | 3 |
| `00870200` | `0xa0` |
| `00890500` | one random 16-byte value, repeated to the size of the RSA modulus |
| `00880500` | as many bytes, derived from `00890500`, see below |
| `807d0500` | the certificate |
| `00840500` | date the access was added |

The client only accepts an end-entity certificate: one that is its own
authority is refused ("Certificate is an Authority Certificate"). The free
edition allows **two accesses** per container, of either kind.

### The two blocks beside the certificate

The [SSTIC 2024 paper](/sources/#other-published-work) describes how the
client builds `00880500` and `00890500`, which it calls "unexplained fields":

1. a random 16-byte block is drawn, and repeated up to the size of the RSA
   modulus: that is `00890500`;
2. it is encrypted with AES-CBC, under the archive key and a zero IV;
3. the result is encrypted with the recipient's RSA public key, PKCS#1 v1.5;
4. that result is encrypted again with AES-CBC, under the archive key and a
   zero IV: that is `00880500`.

Only someone who holds the archive key can derive the second block from the
first; the RSA private key plays no part. The paper's author supposes a check
of the knowledge of the secret when an archive is re-encrypted, and does not
conclude.

What oxzed has checked of this, on an archive of ZED! FREE 2026.3.6 with an
RSA-2048 certificate: `00890500` is one 16-byte value repeated sixteen times.
The chain itself is **not reproduced**: with a deterministic padding it does
not give `00880500`, and a random padding cannot be checked without the
private key. oxzed does not write these fields, having no certificate access
to write.

:::note
oxzed lists certificate accesses and does not open an archive through one: it
has no RSA implementation. The password accesses of the same archive work as
usual.
:::

## The secondary key

The `801c0600` block, absent from the 2017 specification, holds a **second
16-byte key wrapped with the archive key**:

| field | content |
|---|---|
| `00e00500` | the wrapped key, 32 bytes |
| `00e10200` | 102 |
| `00e20500` | IV of the wrapping |
| `00e30300` | 16 opaque bytes |
| `00e40200` | 16, size of the wrapped key |

Decrypting `00e00500` in AES-CBC with the archive key and the IV `00e20500`
yields perfect PKCS#7 padding (16 bytes of `0x10`) on two separate archives.
Code **102** therefore most likely designates AES-CBC with padding, next to
codes 103 and 104 for the unpadded modes. It also appears in every password
access entry (`807c0200`), where the same scheme wraps the archive key.

What is established, each point tested in isolation:

- **removed** from a real archive, the block makes it **unopenable**: the client
  returns to its home screen, without a message;
- **randomising** `00e30300` only triggers the alteration warning;
- the **purpose** of this secondary key is to key the
  [seals](/format/integrity/): each sealed object carries an
  HMAC-SHA-256 computed with it. This is the key's only identified use, and it
  explains why the block is required, without it the client cannot check the
  seals at all.

:::note[A near miss worth recording]
This page used to conclude the opposite: "none of the unidentified digests is an
HMAC-SHA1 or HMAC-SHA256 computed with it". That was true as written: the MAC
had been tried over the **objects**. It covers their SHA-256 instead. The
hypothesis was right and the test one indirection short: when a construction is
nearly certain, vary its framing before abandoning it.

Knowing the key's purpose was not enough, on its own, to make an archive
acceptable to the client: the alteration check also covers
[the physical file](/format/integrity/#what-the-check-covers), through the
seal stream's root digest. That digest is reproduced as well, and the client
now accepts oxzed's archives without a warning.
:::

## What remains visible

The access list is obfuscated, not encrypted: without a password, one can read
user names, access types, privileges, salts and iteration counts. An offline
attacker therefore has everything needed to test passwords against
`pba_checksum`, at a cost of 200,000 iterations of the derivation per guess.
