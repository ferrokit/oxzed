---
title: Integrity seals
description: The _seals property, the seal stream, and the digests that make the official client accept an archive it did not write.
---

2025 archives carry a third OLEPS property, `_seals`, absent from the 2017
specification, and an 8,192-byte `~zedCFSTG_PGI_SEAL_STREAM` stream. Together
they let the client detect that an archive was modified after it was sealed.
They are keyed by a key the archive carries, which the password opens: whoever
holds the password computes them like any other field of the format.

Each file entry of the catalog also carries
[two seals of its own](#a-pair-of-seals-per-file), which the client checks
before extracting the file.

All of it is reproduced. An archive produced by `oxzed create` is opened by ZED!
FREE 2025.1.14 and 2026.3.6 without any alteration warning, and the latter
extracts its files.

## `_seals`: a pair per object

A TLV sequence: two integers, then six 32-byte digests that come **in pairs**.
Each pair seals one object with a plain digest and a keyed one.

| type | value |
|---|---|
| `80100200` | 1 |
| `80110200` | 3, algorithm identifier, not a counter |
| `80120500` | **SHA-256** of the `_ctlfile` blob, as stored (obfuscated) |
| `80130500` | **HMAC-SHA-256**(secondary key, `80120500`) |
| `80140500` | **SHA-256** of the `_catalog` blob |
| `80150500` | **HMAC-SHA-256**(secondary key, `80140500`) |
| `00160500` | **SHA-256** of the `prop0005` stream (watermark) |
| `00170500` | **HMAC-SHA-256**(secondary key, `00160500`) |

The key is the [secondary key](/format/access/#the-secondary-key) wrapped in the
`801c0600` block, used directly: no derivation, no salt. The MAC covers the
32-byte digest, not the object itself. That one indirection is why the
recipe stayed hidden so long: HMAC under the secondary key *had* been tried,
over the objects.

It also explains why `801c0600` is required: it carries the only key the seals
use, and without it the client cannot check them and gives up without a message.

:::note[How it was established]
By enumeration against the four fixtures, with `research/seal_search.rs`: the
archive's secrets, raw and PKCS#12-derived under every identifier, salt and
iteration count the archive declares, crossed with candidate messages and
constructions. One recipe reproduces all three keyed digests on **all four**
archives, and the three known SHA-256 fall out of the same run as a control.

What pointed the way: `prop0005` is byte-identical in all four fixtures, yet its
paired digest `00170500` differs in each. Same message, different results, so
the key is per-archive, carried by the archive rather than embedded in the
client, which closed the search onto material we already hold.
:::

## The seal stream

`~zedCFSTG_PGI_SEAL_STREAM` is 8,192 bytes of which **148 are used**; the rest
is zero padding. An 8-byte little-endian header: a count and the payload
length, then ordinary TLV:

```text
80100200 = 1                 version
80110500 = FILETIME          creation date
80120600 { 80210200 = 1, 80220200 = 0x00100000, 80230200 = 2 }
80130600 { 80100200 = 1, 80120600 { 80300500 = 32-byte root digest } }
```

`oxzed::seals::build_stream` reproduces this stream byte for byte, root digest
included. Every field but the date and the digest is a constant.

### The root digest

```
root = HMAC-SHA-256(seal key, SHA-256(container, payload masked) || date)
```

- the **container** is hashed as a file, every one of its bytes;
- its own 148-byte payload is overwritten with **`0xa5`** beforehand, so the
  digest does not cover itself;
- `date` is the stream's own `80110500` value, 8 bytes as stored, appended after
  the digest: a 40-byte message in all;
- the key is the secondary key, the same one that keys the `_seals` pairs.

Verified on all four fixtures by `tests/seals.rs`.

Because the digest covers the finished file, an archive is **sealed after it is
written**: the stream goes out with a zero placeholder, then
`seals::finalize_container` computes the digest and patches it in. Patching
changes nothing the digest sees (those bytes sit inside the masked region), so
the scheme is self-consistent rather than circular.

:::note[The mask]
Not zero, not `0xff`: `0xa5`. The same construction, mask included, is
also described by the [go-fde/zed](https://github.com/go-fde/zed)
project, see [Sources](/sources/#other-published-work).
:::

### Containers larger than 1 MiB

`80220200` = 0x00100000 = 1 MiB is a **segment size**. The container is cut into
1 MiB segments, the last one shorter, each hashed on its own, and the hashes are
concatenated into the HMAC's message:

```text
root = HMAC-SHA-256(seal key, SHA-256(segment 0) || SHA-256(segment 1) || ... || date)
```

There is still a single stored digest: the stream does not grow. Under 1 MiB
there is one segment and this is the formula above. A container of exactly
1 MiB or 2 MiB has one or two segments, with no empty one appended.

:::note[How it was found]
With ZED! FREE 2026.3.6 as an oracle, on archives written by oxzed
(`research/segment_probe.rs`). An archive just under 1 MiB sealed with the
single hash is accepted; just over, the client reports an alteration. From
there, on a two-segment archive:

| hypothesis | client |
|---|---|
| several `80300500` digests in the record, or several records | refused, "Data encoding error (code 2)" |
| HMAC over SHA-256 of the concatenated segment hashes | alteration |
| HMAC over per-segment HMACs, with or without the date | alteration |
| first segment only, or last segment only | alteration |
| **HMAC over the concatenated segment hashes, then the date** | **accepted silently** |

Confirmed on three segments, at exactly 1 MiB and 2 MiB, and in AES-256.

That was what the client accepts. What it **writes** came next: a 3 MB archive
created in the client itself, through its interface, carries exactly the digest
this formula gives. `tests/client_2026.rs` checks it.
:::

## A pair of seals per file

Each file entry of the `_catalog` carries two more 32-byte values, under the
same secondary key:

| field | covers |
|---|---|
| `00400500` | the file's **content**, before compression |
| `00410500` | the file's **stream as stored**: compressed, then encrypted |

Both use one construction, over 512-byte blocks of the data:

```text
h(i)  = SHA-256(i on 8 bytes, little-endian || file_id || block i)
seal  = HMAC-SHA-256(secondary key, file_id || h(0) xor h(1) xor ...)
```

The block digests are combined by **XOR**, which lets a seal be updated when
one block of a large file is rewritten, without rehashing the rest. The index
and the `file_id` hashed with every block are what keep that from being a
weakness: blocks cannot be reordered within a file, nor moved to another one.
Empty data has no block; the XOR is then 32 zero bytes, and the seal still
depends on the `file_id`. The last block is hashed at its own length, without
padding.

**The client checks `00410500` before it extracts a file.** When it does not
match, opening and listing are unaffected, no alteration warning is shown, and
extraction fails with:

> Cannot extract file
> [Warning: corrupted encrypted container. Modification unauthorized by the
> creator was performed.]

`00400500` is not checked at that point: with a wrong value and correct seals
everywhere else, the file extracts normally.

Mutating a client archive with the other seals recomputed
(`research/reseal.rs`) shows which of the two values matters and that it
covers the ciphertext. The construction is the one the
[go-fde/zed](https://github.com/go-fde/zed) project publishes, see
[Sources](/sources/#other-published-work); it reproduces
both values on every file of five archives written by that client, 38 files
from 0 bytes to 3 MB, which `tests/client_2026.rs` checks. That the 2026
client applies the same check to archives declaring the 2025.1.14 markers is
the reason to believe that version uses the same construction; it was not
re-verified against a 2025.1.14 installation.

`oxzed extract` performs the same check and refuses a file whose stream seal
is wrong, unless `--no-verify` is given. A wrong content seal is reported as a
warning.

## What the check covers

The whole **physical file**. Three in-place changes to an otherwise untouched
client archive, same size, one byte each:

| change | result |
|---|---|
| the 144 bytes of CFB directory-entry timestamps zeroed | warning |
| one byte flipped at offset 2000 (header reserved padding: all zeros, belonging to nothing) | warning |
| one byte flipped past `prop0005`'s declared 6,464 bytes, allocated slack, zero | warning |

None of those bytes belongs to a sealed object, to the FAT, or to a useful
directory field. Which is also why a **rebuilt** container is rejected however
faithfully its blobs are copied: the sector layout differs, so the bytes differ
 (1,420 out of 45,056 for an otherwise verbatim rebuild), and a copied root
digest no longer matches the file it is supposed to cover.

## The alteration warning

:::tip[oxzed's archives do not trigger it]
An archive written by `oxzed create`, or modified by `oxzed add`, `rm`,
`add-user`, `rm-user` or `passwd`, is opened by the official client **without this warning** and
read-write. This section describes what the client does when the seals are
wrong, and the experiments that showed which seals matter; the warning lines
in the table below are those experiments, not oxzed's normal output.
:::

When the seals do not match, the client displays, after the password:

> *An alteration of the encrypted container was detected: a modification
> unauthorized by the creator of the container was performed. [...] Do you still
> want to continue to use this encrypted container? In this case the container
> will be set as read only.*

If accepted, the archive opens **read-only**: files are listed and their names
decrypted, but actions are restricted.

Observations on ZED! FREE 2025.1.14, every run made with
[`tools/zed-open.sh`](/client/sandbox/), which drives the client through
accessibility and reads its verdict rather than relying on a screenshot:

| archive | verdict |
|---|---|
| produced by the client, untouched, renamed (control) | **accepted silently** |
| written without the seal stream, four seal digests | alteration warning |
| `create`, four digests and the stream | **accepted silently** |
| `create --template`, six digests and the stream | **accepted silently**, twice |
| rebuilt, every blob verbatim, seals valid, root not recomputed | alteration warning |
| ...plus the CFB directory timestamps restored | alteration warning |
| ...plus the metadata stream copied verbatim as well | alteration warning |

So the auxiliary property set is **not required**: `--template` makes the third
seal pair computable, and the client does not ask for it. Only the seal stream
mattered, which is why oxzed always writes it. The second row cannot be
reproduced with today's command line: the option that left the stream out was
removed.

:::note[What "accepted" rests on]
On 2025.1.14, the **absence of the alteration warning**: the client's own
stated trigger for read-only, with a control archive in the same session and
the differential reproduced on two separate archives.

On 2026.3.6, the same, and writes exercised through the interface: on an
archive oxzed created, the client extracts every file, adds a file, adds a
user, deletes and renames, and oxzed reads the result back.
:::

## Erratum

This page once explained that a `_seals` copied verbatim fails because
rebuilding re-obfuscates the `_ctlfile` with a fresh IV, and concluded that "nothing
structural is involved".

**That conclusion was wrong.** A rebuild copying *every* blob
byte for byte, seals included, leaves every digest valid and still triggers the
warning. The explanation was plausible, it accounted for the observation, and it
was not the cause: the check covers the file, structure and dead space included.

## What remains unidentified

| element | status |
|---|---|
| `00e30300` | 16 opaque bytes inside `801c0600` |

It blocks nothing: it lives inside the `_ctlfile`, so the pair that seals that
object is the only check the client performs on it. oxzed fills it with random
bytes and the client accepts the result.

:::caution[Erratum: the per-file values were not inert]
`00400500` and `00410500` were long listed here as unidentified and harmless,
and oxzed wrote random bytes in them. The test behind that conclusion only
**opened** the archive in the client, which lists it without complaint. The
client checks `00410500` when it **extracts**, and refused every file of every
archive oxzed had written. They are the
[per-file seals](#a-pair-of-seals-per-file), now computed.

The enumeration that failed on them had the right ingredients, key, `file_id`,
stream, but not the shape: a digest per 512-byte block, XORed.
:::

## What the SSTIC 2024 paper reports

The [paper](/sources/#other-published-work) studied the clients of 2023. On
integrity it agrees with this page, and adds some history:

- the seal stream appeared around 2021, and the clients of the time accepted
  an archive **without** it, with no warning at opening. The clients of 2025
  and 2026 do not: without it they report an alteration, see
  [above](#the-alteration-warning);
- removing the keyed digest from `_seals` disabled the protection of the
  files and of their names, the client only warning at opening. This was
  reported to the publisher and corrected (CVE-2023-50442);
- its figure 11 shows the per-file value as an HMAC-SHA-256 over SHA-256
  digests of numbered blocks combined by XOR, which is the construction of the
  [per-file seals](#a-pair-of-seals-per-file) described here.

## What this implies

- **The seals do not protect confidentiality.** Their absence or invalidity does
  not block opening: the client warns, switches to read-only, and decrypts
  names. A wrong [per-file seal](#a-pair-of-seals-per-file) does block
  extracting that file.
- **They flag a modification**, as a safeguard against tampering in transit, not
  as an access control. A holder of the password can recompute them, which is
  exactly what makes them reproducible here.
- **They are verifiable when reading.** `oxzed::seals::verify` tells an intact
  archive from a modified one, given the password; `seals::root_digest` does the
  same for the container as a whole.
- **Whoever writes an archive back vouches for it.** A holder of the password
  who modifies an archive recomputes every seal over what is there. If
  someone without the password altered it first, the new seals cover the
  alteration, and the next reader sees an archive in order. oxzed checks the
  seals of the original before `add`, `rm`, `add-user`, `rm-user` and
  `passwd`, and refuses to change an archive they do not hold for.
- **They hold only as long as their key is there.** The seal key is wrapped
  in block `801c0600` of `_ctlfile`, and `_ctlfile` is protected by a key
  every archive shares: removing the block takes no password, and leaves
  nothing to check a seal with. A reader that took the missing key for "an
  archive older than the seals" would accept any change made after that. oxzed
  counts it as a defect, `Defect::NoSealKey`: `oxzed extract` refuses such an
  archive unless `--allow-unsealed` is given, and the library's checked
  readings refuse it too. ZED! FREE 2026.3.6 refuses it as well, before it
  asks for a password: "Cannot open encrypted container [Invalid or
  unsupported encrypted data.]", where the same archive rewritten with its
  block in place only gets the alteration warning.

## The client's processing order

The moment at which each defect makes opening fail tells us the order in which
the client processes an archive:

| step | observed defect | message |
|---|---|---|
| 1. `_ctlfile` envelope, access list | version `0100`, missing `login_md5`, an access whose fields no longer read (one bit of the stored `_ctlfile` changed), block `801c0600` removed | "*Invalid or unsupported encrypted data*", **before** the password is even requested |
| 2. password check | wrong password | access refused |
| 3. `_ctlfile` content | wrong `00f00200`/`00f10200` constants | "*Invalid data*", right **after** the password |
| 4. **seal check** | non-original archive | alteration warning |
| 5. catalog parsing | missing header | "*Data encoding error (code 5)*", **after** the warning |

For each row, the effect was isolated by varying only that defect between two
archives.
