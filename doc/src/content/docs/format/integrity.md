---
title: Integrity seals
description: The _seals property, the seal stream, and the digests that make the official client accept an archive it did not write.
---

2025 archives carry a third OLEPS property, `_seals`, absent from the 2017
specification, and an 8,192-byte `~zedCFSTG_PGI_SEAL_STREAM` stream. Together
they let the client detect that an archive was modified by software other than
itself, and, reproduced, they are what makes it accept one.

Both are reproduced. An archive produced by `oxzed create` is opened by ZED!
FREE 2025.1.14 without any alteration warning.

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
By enumeration against the four fixtures, with `examples/seal_search.rs`: the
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
is zero padding. An 8-byte little-endian header: a count and the payload length
, then ordinary TLV:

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
(`examples/segment_probe.rs`). An archive just under 1 MiB sealed with the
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
| `create --no-seal-stream`, four seal digests, no stream | alteration warning |
| `create`, four digests and the stream | **accepted silently** |
| `create --template`, six digests and the stream | **accepted silently**, twice |
| rebuilt, every blob verbatim, seals valid, root not recomputed | alteration warning |
| ...plus the CFB directory timestamps restored | alteration warning |
| ...plus the metadata stream copied verbatim as well | alteration warning |

So the auxiliary property set is **not required**: `--template` makes the third
seal pair computable, and the client does not ask for it. Only the seal stream
mattered, which is why it is emitted by default.

:::caution[What "accepted" rests on]
The **absence of the alteration warning**: the client's own stated trigger for
read-only, with a control archive in the same session and the differential
reproduced on two separate archives.

**No write was exercised through the client's interface.** Its toolbar is
hand-drawn, and accessibility exposes neither it nor any read-only marker in the
window title or in widget sensitivity; both were checked and carry no signal.
:::

## Erratum

**That conclusion was wrong.** A rebuild copying *every* blob
byte for byte, seals included, leaves every digest valid and still triggers the
warning. The explanation was plausible, it accounted for the observation, and it
was not the cause: the check covers the file, structure and dead space included.

## What remains unidentified

| element | status |
|---|---|
| `00400500`, `00410500` | 32 bytes each, per catalog entry, derivation unknown |
| `00e30300` | 16 opaque bytes inside `801c0600` |

Neither blocks anything. All three live inside a sealed object: the
`_catalog` for the first two, the `_ctlfile` for the third, so the pair that
seals that object is the only check the client performs on them. oxzed fills
them with random bytes and the client accepts the result.

The per-entry pair resisted the same enumeration as the rest, extended to each
file's objects, encrypted stream, compressed plaintext, plaintext, name
ciphertext, and to keys diversified by `file_id`, the pattern the format uses
for content IVs. They are also not a pair in the `_seals` sense:
`00410500 ≠ HMAC(seal key, 00400500)`, in either direction, on every entry.

## What this implies

- **The seals do not protect confidentiality.** Their absence or invalidity does
  not block opening: the client warns, switches to read-only, and decrypts.
- **They flag a modification**, as a safeguard against tampering in transit, not
  as an access control. A holder of the password can recompute them, which is
  exactly what makes them reproducible here.
- **They are verifiable when reading.** `oxzed::seals::verify` tells an intact
  archive from a modified one, given the password; `seals::root_digest` does the
  same for the container as a whole.

## The client's processing order

The moment at which each defect makes opening fail tells us the order in which
the client processes an archive:

| step | observed defect | message |
|---|---|---|
| 1. `_ctlfile` envelope, access list | version `0100`, missing `login_md5` | "*Invalid or unsupported encrypted data*", **before** the password is even requested |
| 2. password check | wrong password | access refused |
| 3. `_ctlfile` content | wrong `00f00200`/`00f10200` constants | "*Invalid data*", right **after** the password |
| 4. **seal check** | non-original archive | alteration warning |
| 5. catalog parsing | missing header | "*Data encoding error (code 5)*", **after** the warning |

For each row, the effect was isolated by varying only that defect between two
archives.
