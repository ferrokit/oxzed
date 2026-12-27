---
title: Overview
description: General structure of a .zed archive, from the container to the encrypted streams.
---

A `.zed` archive is an **MS-CFB** file (*Compound File Binary*), the container
format of legacy Office documents. It is recognised by its signature:

```
D0 CF 11 E0 A1 B1 1A E1
```

An MS-CFB container is a small file system: it holds **streams** (the
equivalent of files) and **storages** (the equivalent of directories). A `.zed`
archive stores its metadata and the content of each archived file in it.

## The streams of an archive

Inventory of an archive produced by ZED! FREE 2025.1.14, containing three
files:

| stream | size | role |
|---|---|---|
| `\x05` `5haaaaqaIekzeecnWj31zxh0Nc` | 2,100 B | **metadata**: OLEPS properties |
| `2E656D59706F4A111E8C4B643060A0` | 35 B | encrypted content of a file |
| `C5262E7CF3D810278E4E38F7FF8C1A` | 4,107 B | encrypted content of a file |
| `E1782BE1A8D178B02F045B9B810595` | 25 B | encrypted content of a file |
| `\x05` `RydaaaqaIekzeecnWj31zxh0Nc` / `CONTENTS` | 244 B | auxiliary properties |
| `\x05` `RydaaaqaIekzeecnWj31zxh0Nc` / `prop0005` | 6,464 B | watermark |
| `~zedCFSTG_PGI_SEAL_STREAM` | 8,192 B | seal |

The `\x05` character at the start of a name is the MS-OLEPS convention for a
property stream.

- **The metadata stream** carries three blocks: the
  [`_ctlfile`](/format/ctlfile/) (global properties and access list,
  obfuscated), the `_catalog` (file list, in clear) and, absent from the 2017
  specification,
  [`_seals`](/format/integrity/) (integrity digests). See
  [OLEPS metadata](/format/metadata/).
- **Each archived file** occupies its own stream, whose
  [name derives from its identifier](/format/encryption/#stream-name-of-a-file).
  Directories have no stream.
- **The `Ryd...` storage** is a *second* OLEPS property set, holding the watermark
  the client shows in the background. The 2017 specification calls it optional,
  and so it proves to be: the client accepts archives without it. oxzed emits it
  only on `--template`, which copies it from a reference archive: it cannot be
  built from scratch. See [the auxiliary property
  set](/format/metadata/#the-auxiliary-property-set).
- **The `~zedCFSTG_PGI_SEAL_STREAM` stream** is absent from the 2017
  specification, and it is the one piece that matters when writing: its root
  digest covers the **whole container**, so without it the client reports an
  alteration and opens the archive read-only. oxzed emits it by default. See
  [Integrity seals](/format/integrity/).

## The key model

```
           password ──PKCS#12 or PBKDF2──► user key ─┐
                                                      │ AES-CBC
  RSA certificate ──RSA-OAEP───────────────────────── ┤ (decrypts)
                                                      ▼
                                             ┌─ archive key ─┐
                                             │               │
                                       file names       file contents
                                       (AES-CBC-CTS)    (zlib, then AES in
                                                         512-byte chunks)
```

1. A single **archive key**, of 16 or 32 bytes, encrypts all names and all
   contents. A **secondary key**, wrapped with it, keys the
   [integrity seals](/format/integrity/) and nothing else.
2. This key is stored **once per access entry**, encrypted with a key specific
   to that entry. Adding a recipient means adding a copy of the archive key
   encrypted for them; the content is not re-encrypted.
3. For a password access entry, the user key is **derived** from the password:
   with the PKCS#12 method up to the 2025 client, with PBKDF2 in the 2026 one.
   See [Access and keys](/format/access/).

## What is readable without a secret

An archive reveals a lot without a password:

- the application that created it and its creation date;
- the encryption mode and the key size;
- the list of access entries: user names, access type, privileges, derivation
  parameters;
- the **complete hierarchy** of files and directories, with sizes and dates;
- a **half-anonymized name** for each file, which keeps the extension:
  `File1.txt`, `File2.bin`.

:::caution[The extension leaks]
The half-anonymized name is stored **in clear** in the `_catalog`. It reveals
each file's extension, its exact size before compression, and its dates. Only
the real name is encrypted.
:::

## Limits of the free edition

The publisher describes ZED! FREE as a mere reader. Builds 2025.1.14 and
2026.3.6 nevertheless create archives, with these restrictions: AES-128 only,
at most 200 files, two access entries. See [ZED! FREE](/client/zed-free/).
