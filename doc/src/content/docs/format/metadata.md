---
title: OLEPS metadata
description: The metadata stream, its named properties and the index trap.
---

An archive's metadata fits in a single stream, named:

```
\x05 5haaaaqaIekzeecnWj31zxh0Nc
```

that is, the byte `0x05` followed by 26 ASCII characters. This name is unchanged
between 2017 and 2025.

The stream follows the **MS-OLEPS** format (*OLE Property Set*), the same one
used for Office document properties: a set of typed properties, designated by a
numeric identifier, with a dictionary that maps names to some identifiers.

## Stream structure

```
PropertySetStream
├── byte order           FE FF          (little-endian)
├── version              0
├── system identifier    0x00020005
├── CLSID                fa000000 0488a84c 886836f5 9defd14d
├── number of sets       1
└── FMTID + offset       ff000000 0488a84c 886836f5 9defd14d
        │
        └── PropertySet
            ├── size, number of properties
            ├── table (identifier, offset) × n
            ├── id 1    code page         VT_I2  = 1200 (UTF-16)
            ├── id 0x80000000  locale     VT_UI4 = 1033 (en-US)
            ├── id 0    dictionary        names → identifiers
            ├── id 4    _ctlfile          VT_BLOB
            ├── id 5    _catalog          VT_BLOB
            └── id 6    _seals            VT_BLOB   (2025)
```

The three useful properties are `VT_BLOB` (type `0x0041`): a 4-byte integer
giving the length, then the bytes. Their content is
[structured as TLV](/format/tlv/).

The CLSID is not zero, contrary to what this page said for a while: it is
the FMTID with its first byte changed from `ff` to `fa`, identical on every
archive observed. oxzed writes sixteen zero bytes there and omits the locale
property altogether, emitting five properties rather than six, and the client
accepts that. Neither is required; both are differences between our writer and
the client's, recorded here rather than smoothed over.

## The dictionary

The property with identifier **0** has no type field: it starts directly with
its number of entries. Each entry maps an identifier to a name:

| field | size |
|---|---|
| identifier | 4 bytes |
| length | 4 bytes |
| name | *length* characters |

With code page 1200, names are in **UTF-16LE** and the length counts
**characters** (final NUL included), not bytes. Each entry is aligned on 4
bytes.

Dictionary of a 2025 archive:

| identifier | name |
|---|---|
| 4 | `_ctlfile` |
| 5 | `_catalog` |
| 6 | `_seals` |

## The index trap

:::danger[Never read these properties by index]
The 2017 specification puts `_ctlfile` at index **3** and `_catalog` at index
**4**. In 2025 archives they are at **4** and **5**, and `_seals` occupies **6**.

A reader that hard-codes these indices therefore reads the wrong properties.
This is the case of the reference extractor `zedie.py`: `_CTLFILE_IDX = 3`,
`_CATALOG_IDX = 4`.

**Names must be resolved through the dictionary.** That is what it is for.
:::

A property that is present but missing from the dictionary must not be silently
dropped: it is the sign of a format addition.

## The three blocks

| property | content | protection |
|---|---|---|
| [`_ctlfile`](/format/ctlfile/) | global properties, access list, secondary key | obfuscation with a static key |
| `_catalog` | list of files and directories | **none** |
| [`_seals`](/format/integrity/) | integrity digests | none, but three of the six are keyed |

The `_catalog` is stored in clear: only the real names it contains are
encrypted, with the archive key. That is why an archive's hierarchy, sizes and
dates are readable without a password.

## The auxiliary property set

A 2025 archive carries a **second** property set, in its own storage whose name
differs from the metadata stream's by three characters, `Ryd` instead of `5ha`:

| stream | size | content |
|---|---|---|
| `\x05Ryd...` / `CONTENTS` | 244 B | the set's own index |
| `\x05Ryd...` / `prop0005` | 6,464 B | the watermark |

Both are **byte-identical across every fixture**, and `prop0005` has an entropy
of 7.93 bits per byte. Invariant and incompressible: a blob the installation
produced once, not something derived per archive. It cannot be built from
scratch, which is why `oxzed create --template` copies it from an archive you
own rather than oxzed shipping one: it would be the wrong installation's, and
redistributing a watermark is not ours to do.

Its presence makes the third [seal pair](/format/integrity/) computable. The
client does not require it: archives without it are accepted.
