//! Diagnostic tool: searches for the derivation of the integrity digests the
//! 2017 specification does not document, by enumeration against archives
//! produced by the official client.
//!
//! # What it found
//!
//! Of the six 32-byte digests of `_seals`, three were known to be the plain
//! SHA-256 of the object they seal. The other three, `80130500`, `80150500`,
//! `00170500`, matched no plain SHA-256 and were left random by `create`,
//! which is why the client reported an alteration and opened read-only.
//!
//! This tool settled them:
//!
//! ```text
//! 80130500 = HMAC-SHA-256(secondary key, 80120500)
//! 80150500 = HMAC-SHA-256(secondary key, 80140500)
//! 00170500 = HMAC-SHA-256(secondary key, 00160500)
//! ```
//!
//! The key is the secondary key wrapped in the `801c0600` block, used
//! **directly**, with no derivation. One recipe, all three digests, all four
//! fixtures. The result now lives in `src/seals.rs` and is kept by
//! `tests/seals.rs`; this tool remains so that the search can be re-run,
//! widened, or pointed at what is still open.
//!
//! # What set the direction
//!
//! The `prop0005` stream is **byte-identical in all four fixtures**, yet its
//! paired digest `00170500` differs in each. Same message, different results:
//! the key had to be per-archive, hence carried by the archive rather than
//! embedded in the client. That closed the search space onto material we hold.
//!
//! # Still open
//!
//! `00400500` and `00410500`, two 32-byte values per catalog entry. Phase 2
//! below tries the same pair structure on each file's objects. They are the
//! last unidentified integrity values, alongside the opaque `00e30300`.
//!
//! Usage:
//! ```sh
//! cargo run --release --example seal_search -- --dump
//! cargo run --release --example seal_search -- [--full] [fixture.zed ...]
//! ```
//!
//! Defaults to `tests/fixtures/test*.zed` with the fixture password. `--full`
//! widens the key space to every secret, not just the plausible ones.

use std::io::Read;
use std::path::{Path, PathBuf};

use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use oxzed::crypto::kdf::{self, Purpose};
use oxzed::crypto::mac::hmac_sha256;
use oxzed::crypto::Derivation;
use oxzed::tlv::{Tag, Tlv};

/// Password of the test fixtures (see `tests/README.md`).
const FIXTURE_PASSWORD: &str = "ChangeMe!";

// --- the digests under study ----------------------------------------------

const SEAL_DIGESTS: [Tag; 6] = [
    Tag::new([0x80, 0x12, 0x05, 0x00]),
    Tag::new([0x80, 0x13, 0x05, 0x00]),
    Tag::new([0x80, 0x14, 0x05, 0x00]),
    Tag::new([0x80, 0x15, 0x05, 0x00]),
    Tag::new([0x00, 0x16, 0x05, 0x00]),
    Tag::new([0x00, 0x17, 0x05, 0x00]),
];

/// The two per-entry values that remain unidentified.
const ENTRY_DIGESTS: [Tag; 2] = [
    Tag::new([0x00, 0x40, 0x05, 0x00]),
    Tag::new([0x00, 0x41, 0x05, 0x00]),
];

const T_BLOCK_1C: Tag = Tag::new([0x80, 0x1c, 0x06, 0x00]);
const T_WRAP_IV: Tag = Tag::new([0x00, 0xe2, 0x05, 0x00]);
const T_OPAQUE_E3: Tag = Tag::new([0x00, 0xe3, 0x03, 0x00]);

const T_FILEPROPS: Tag = Tag::new([0x80, 0x11, 0x06, 0x00]);
const T_FILES_IV: Tag = Tag::new([0x80, 0x28, 0x05, 0x00]);
const T_GUID_22: Tag = Tag::new([0x00, 0x22, 0x03, 0x00]);
const T_UNKNOWN_25: Tag = Tag::new([0x80, 0x25, 0x03, 0x00]);
const T_FILE_ID: Tag = Tag::new([0x80, 0x30, 0x05, 0x00]);

/// Path down the seal stream's TLV to its single 32-byte digest.
const T_SEALSTREAM_OUTER: Tag = Tag::new([0x80, 0x13, 0x06, 0x00]);
const T_SEALSTREAM_INNER: Tag = Tag::new([0x80, 0x12, 0x06, 0x00]);
const T_SEALSTREAM_DIGEST: Tag = Tag::new([0x80, 0x30, 0x05, 0x00]);

const T_ACCESSLIST: Tag = Tag::new([0x80, 0x14, 0x06, 0x00]);
const T_PASSWORDUSER: Tag = Tag::new([0x80, 0x61, 0x06, 0x00]);
const T_PBE_SALT: Tag = Tag::new([0x80, 0x76, 0x05, 0x00]);
const T_PBA_SALT: Tag = Tag::new([0x80, 0x7a, 0x05, 0x00]);
const T_PBA_CHECKSUM: Tag = Tag::new([0x80, 0x79, 0x05, 0x00]);

type Err = Box<dyn std::error::Error>;

/// The two streams the 2017 specification does not describe.
type AuxStreams = (Option<Vec<u8>>, Option<Vec<u8>>);

/// A named byte string, so a match is reported in words rather than as an
/// index into an anonymous table.
struct Named {
    name: String,
    bytes: Vec<u8>,
}

fn named(name: impl Into<String>, bytes: Vec<u8>) -> Named {
    Named {
        name: name.into(),
        bytes,
    }
}

/// One file's objects and the two digests to reproduce for it.
struct EntryCase {
    name: String,
    file_id: Vec<u8>,
    objects: Vec<Named>,
    digests: Vec<(Tag, Vec<u8>)>,
}

/// Everything one archive offers the search.
struct Context {
    label: String,
    objects: Vec<Named>,
    secrets: Vec<Named>,
    salts: Vec<Named>,
    iterations: Vec<u32>,
    digests: Vec<(Tag, Vec<u8>)>,
    entries: Vec<EntryCase>,
    /// Objects the seal stream's root digest could cover.
    root_objects: Vec<Named>,
    /// That digest, when the seal stream is present and parses.
    root_digest: Option<Vec<u8>>,
}

fn sub(tlv: &Tlv, tag: Tag) -> Result<Tlv, Err> {
    tlv.get_sub(tag)?
        .ok_or_else(|| format!("block {tag} missing").into())
}

fn field(tlv: &Tlv, tag: Tag) -> Result<Vec<u8>, Err> {
    tlv.get(tag)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| format!("field {tag} missing").into())
}

fn load(path: &Path, password: &str) -> Result<Context, Err> {
    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("?")
        .to_string();

    let mut container = oxzed::cfb::Container::open(path)?;
    let props = oxzed::oleps::parse(&container.metadata_stream()?)?;
    let ctlfile_blob = props.get("_ctlfile")?.to_vec();
    let catalog = props.get("_catalog")?.to_vec();
    let seals_raw = props.get("_seals")?.to_vec();

    let ctlfile_plain = oxzed::meta::deobfuscate_ctlfile(&ctlfile_blob)?;
    let ctl = Tlv::parse(&ctlfile_plain)?;

    let meta = oxzed::read_metadata(path)?;
    let archive_key = oxzed::extract::unlock(&meta, None, password)?;
    let secondary_key = oxzed::seals::seal_key(&ctlfile_plain, &archive_key)?;

    let block1c = sub(&ctl, T_BLOCK_1C)?;
    let wrap_iv = field(&block1c, T_WRAP_IV)?;
    let opaque_e3 = field(&block1c, T_OPAQUE_E3)?;

    let fileprops = sub(&ctl, T_FILEPROPS)?;
    let files_iv = field(&fileprops, T_FILES_IV)?;

    let access = sub(&sub(&ctl, T_ACCESSLIST)?, T_PASSWORDUSER)?;
    let pba_checksum = field(&access, T_PBA_CHECKSUM)?;

    let (prop0005, seal_stream) = auxiliary_streams(path)?;

    let mut objects = vec![
        named("_ctlfile blob (as stored)", ctlfile_blob),
        named("_ctlfile plaintext", ctlfile_plain),
        named("_catalog", catalog.clone()),
    ];
    objects.extend(prop0005.map(|p| named("prop0005 stream", p)));
    objects.extend(
        seal_stream
            .as_deref()
            .map(|s| named("seal stream", s.to_vec())),
    );

    let secrets = vec![
        named("archive key", archive_key.to_vec()),
        named("secondary key", secondary_key.to_vec()),
        named("archive key || secondary key", {
            let mut v = archive_key.to_vec();
            v.extend_from_slice(&secondary_key);
            v
        }),
        named("secondary key || archive key", {
            let mut v = secondary_key.to_vec();
            v.extend_from_slice(&archive_key);
            v
        }),
        named("00e30300", opaque_e3.clone()),
        named("secondary key || 00e30300", {
            let mut v = secondary_key.to_vec();
            v.extend_from_slice(&opaque_e3);
            v
        }),
        named("password (UTF-16BE + NUL)", utf16be_nul(password)),
        named("password (UTF-8)", password.as_bytes().to_vec()),
        named("pba_checksum", pba_checksum),
        named("files_iv", files_iv.clone()),
    ];

    let salts = vec![
        named("(none)", Vec::new()),
        named("00e30300", opaque_e3),
        named("pbe_salt", field(&access, T_PBE_SALT)?),
        named("pba_salt", field(&access, T_PBA_SALT)?),
        named("files_iv", files_iv),
        named("00220300", field(&fileprops, T_GUID_22).unwrap_or_default()),
        named(
            "80250300",
            field(&fileprops, T_UNKNOWN_25).unwrap_or_default(),
        ),
        named("00e20500 (wrap IV)", wrap_iv),
    ];

    let seals = Tlv::parse(&seals_raw)?;
    let digests = SEAL_DIGESTS
        .iter()
        .filter_map(|t| seals.get(*t).map(|v| (*t, v.to_vec())))
        .collect();

    let entries = entry_cases(&mut container, &meta, &archive_key, &catalog)?;

    // The seal stream is 8 KB of which ~87 bytes are used: an 8-byte header
    // (count, payload length, both little-endian) then ordinary TLV.
    let root_digest = seal_stream
        .as_deref()
        .and_then(|s| s.get(8..))
        .and_then(|payload| Tlv::parse(payload).ok())
        .and_then(|t| t.get_sub(T_SEALSTREAM_OUTER).ok().flatten())
        .and_then(|t| t.get_sub(T_SEALSTREAM_INNER).ok().flatten())
        .and_then(|t| t.get(T_SEALSTREAM_DIGEST).map(<[u8]>::to_vec));

    // Candidate messages for that digest: the `_seals` property it accompanies,
    // the metadata stream that holds it, and the six seal digests concatenated
    //: a root over the seals is the natural shape for a stream named "SEAL".
    let metadata_stream = container.metadata_stream()?;
    let concat_digests: Vec<u8> = SEAL_DIGESTS
        .iter()
        .filter_map(|t| Tlv::parse(&seals_raw).ok()?.get(*t).map(<[u8]>::to_vec))
        .flatten()
        .collect();
    let seals_tlv = Tlv::parse(&seals_raw)?;
    let pick = |tags: &[Tag]| -> Vec<u8> {
        tags.iter()
            .filter_map(|t| seals_tlv.get(*t).map(<[u8]>::to_vec))
            .flatten()
            .collect()
    };
    let sha_only = pick(&[SEAL_DIGESTS[0], SEAL_DIGESTS[2], SEAL_DIGESTS[4]]);
    let mac_only = pick(&[SEAL_DIGESTS[1], SEAL_DIGESTS[3], SEAL_DIGESTS[5]]);

    // The per-entry values, concatenated in catalog order: if the root covers
    // the file contents, it most likely does so through these.
    let cat_tlv = Tlv::parse(&catalog)?;
    let mut entry_40 = Vec::new();
    let mut entry_both = Vec::new();
    for f in cat_tlv.get_all_sub(T_FILEPROPS)? {
        for tag in ENTRY_DIGESTS {
            if let Some(v) = f.get(tag) {
                entry_both.extend_from_slice(v);
                if tag == ENTRY_DIGESTS[0] {
                    entry_40.extend_from_slice(v);
                }
            }
        }
    }

    // A stream that carries its own MAC usually computes it over itself with
    // the MAC field zeroed, or over everything that precedes it.
    let payload = seal_stream
        .as_deref()
        .and_then(|s| s.get(8..148))
        .unwrap_or_default()
        .to_vec();
    let mut payload_zeroed = payload.clone();
    if payload_zeroed.len() >= 140 {
        payload_zeroed[108..140].fill(0);
    }
    let mut whole_zeroed = seal_stream.clone().unwrap_or_default();
    if whole_zeroed.len() >= 148 {
        whole_zeroed[116..148].fill(0);
    }

    let mut root_objects = vec![
        named("_seals property", seals_raw.clone()),
        named("metadata stream", metadata_stream),
        named("six seal digests concatenated", concat_digests),
        named("three SHA-256 concatenated", sha_only),
        named("three HMAC concatenated", mac_only),
        named("seal stream payload (TLV only)", payload.clone()),
        named("payload, digest field zeroed", payload_zeroed),
        named(
            "payload before the digest",
            payload.get(..108).unwrap_or_default().to_vec(),
        ),
        named("whole stream, digest zeroed", whole_zeroed),
        named("all 00400500 concatenated", entry_40),
        named("all 00400500/00410500 concatenated", entry_both),
    ];
    // The file content streams. The block holding the root digest looks like a
    // list, `80220200` = 0x00100000 = 1 MiB, one digest, every fixture under
    // that size, which reads as one digest per 1 MiB segment of content.
    {
        let mut comp = cfb::CompoundFile::open(std::fs::File::open(path)?)?;
        let names: Vec<String> = comp
            .walk()
            .filter(cfb::Entry::is_stream)
            .map(|e| e.path().to_string_lossy().to_string())
            .filter(|p| {
                let last = p.rsplit('/').next().unwrap_or("");
                last.len() == 30 && last.chars().all(|c| c.is_ascii_hexdigit())
            })
            .collect();

        let mut cfb_order = Vec::new();
        for n in &names {
            let mut buf = Vec::new();
            comp.open_stream(n)?.read_to_end(&mut buf)?;
            cfb_order.extend_from_slice(&buf);
        }
        root_objects.push(named("file streams, CFB order", cfb_order));

        let mut catalog_order = Vec::new();
        for e in meta.entries.iter().filter(|e| !e.is_dir) {
            if let Some(sn) = e.stream_name() {
                if let Some(b) = container.read_stream(&sn)? {
                    catalog_order.extend_from_slice(&b);
                }
            }
        }
        root_objects.push(named("file streams, catalog order", catalog_order));
    }

    // The whole container, with the room the root digest occupies blanked:
    // a stream that carries a digest over its own archive must exclude it.
    {
        let raw = std::fs::read(path)?;
        for (label, zero_len) in [("digest field", 32usize), ("whole seal stream", 8192)] {
            let Some(at) = find_subslice(&raw, seal_stream.as_deref().unwrap_or_default()) else {
                continue;
            };
            let mut copy = raw.clone();
            let from = if zero_len == 32 { at + 116 } else { at };
            if let Some(slice) = copy.get_mut(from..from + zero_len) {
                slice.fill(0);
                root_objects.push(named(format!("whole container, {label} zeroed"), copy));
            }
        }
    }

    // Each seal digest on its own: the root could MAC a single one of them.
    for (i, tag) in SEAL_DIGESTS.iter().enumerate() {
        if let Some(v) = seals_tlv.get(*tag) {
            root_objects.push(named(format!("seal digest #{i} ({tag})"), v.to_vec()));
        }
    }

    Ok(Context {
        label,
        objects,
        secrets,
        salts,
        iterations: vec![1, 1_000, 2_048, 100_000, 200_000],
        digests,
        entries,
        root_objects,
        root_digest,
    })
}

/// Collects, for each file, the objects a per-entry digest could cover, and
/// the two values the client wrote for it.
///
/// The encrypted stream, the compressed plaintext and the plaintext are all
/// included: the digest covers one of them, and which one matters: a digest
/// of the plaintext would leak information about the content, one of the
/// ciphertext would not.
fn entry_cases(
    container: &mut oxzed::cfb::Container,
    meta: &oxzed::meta::Metadata,
    key: &[u8],
    catalog: &[u8],
) -> Result<Vec<EntryCase>, Err> {
    let cat = Tlv::parse(catalog)?;
    let mut out = Vec::new();

    for entry in meta.entries.iter().filter(|e| !e.is_dir) {
        let Some(stream_name) = entry.stream_name() else {
            continue;
        };
        let Some(encrypted) = container.read_stream(&stream_name)? else {
            continue;
        };

        // The catalog fileprops carrying this file's digests, matched by
        // `file_id` rather than by position.
        let mut digests = Vec::new();
        for f in cat.get_all_sub(T_FILEPROPS)? {
            if f.get(T_FILE_ID) != Some(entry.file_id.as_slice()) {
                continue;
            }
            for tag in ENTRY_DIGESTS {
                if let Some(v) = f.get(tag) {
                    digests.push((tag, v.to_vec()));
                }
            }
        }
        if digests.is_empty() {
            continue;
        }

        let compressed = oxzed::extract::file_compressed(container, meta, key, entry)?;
        let plaintext = oxzed::extract::file_contents(container, meta, key, entry)?;
        let name = oxzed::extract::filename(meta, key, entry)?;

        out.push(EntryCase {
            name: name.clone(),
            file_id: entry.file_id.clone(),
            objects: vec![
                named("encrypted stream", encrypted),
                named("compressed plaintext", compressed),
                named("plaintext", plaintext),
                named("name ciphertext", entry.filename_ciphertext.clone()),
                named("name (UTF-16LE)", utf16le(&name)),
                named("file_id", entry.file_id.clone()),
            ],
            digests,
        });
    }
    Ok(out)
}

/// Reads the two streams the 2017 specification does not describe: the
/// `prop0005` of the auxiliary property set, and the seal stream. Looked up by
/// suffix: only that part of their path is stable.
fn auxiliary_streams(path: &Path) -> Result<AuxStreams, Err> {
    use std::io::Read;

    let mut comp = cfb::CompoundFile::open(std::fs::File::open(path)?)?;
    let paths: Vec<String> = comp
        .walk()
        .filter(cfb::Entry::is_stream)
        .map(|e| e.path().to_string_lossy().to_string())
        .collect();

    let mut read = |needle: &str| -> Result<Option<Vec<u8>>, Err> {
        let Some(p) = paths.iter().find(|p| p.contains(needle)) else {
            return Ok(None);
        };
        let mut buf = Vec::new();
        comp.open_stream(p)?.read_to_end(&mut buf)?;
        Ok(Some(buf))
    };
    Ok((read("prop0005")?, read("SEAL_STREAM")?))
}

/// Offset of `needle` in `haystack`, for locating a stream inside the raw
/// container file.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn utf16be_nul(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_be_bytes)
        .collect()
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

// --- constructions --------------------------------------------------------

/// Hand-rolled HMAC, for the hash functions `crate::crypto::mac` does not
/// provide: the library only needs SHA-256, the search explores more.
fn hmac_other<H: Digest + Default>(key: &[u8], msg: &[u8], block: usize) -> Vec<u8> {
    let mut k = if key.len() > block {
        H::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(block, 0);
    let xored = |pad: u8| -> Vec<u8> { k.iter().map(|b| b ^ pad).collect() };

    let mut inner = H::default();
    inner.update(xored(0x36));
    inner.update(msg);
    let inner = inner.finalize();

    let mut outer = H::default();
    outer.update(xored(0x5c));
    outer.update(&inner);
    outer.finalize().to_vec()
}

/// How a 32-byte digest could be built from a key and a message.
///
/// Only 32-byte outputs are retained: the digests are 32 bytes, which rules
/// out HMAC-SHA-1 and the 16-byte MACs (CMAC, GMAC) unless concatenated, a
/// case covered by the last entry alone.
struct Construction {
    name: &'static str,
    /// `true` when the construction ignores the key, so it is tried once.
    keyless: bool,
    f: fn(&[u8], &[u8]) -> Vec<u8>,
}

fn constructions() -> Vec<Construction> {
    fn cat(a: &[u8], b: &[u8]) -> Vec<u8> {
        [a, b].concat()
    }
    vec![
        Construction {
            name: "SHA-256(msg)",
            keyless: true,
            f: |_, m| Sha256::digest(m).to_vec(),
        },
        Construction {
            name: "SHA-512(msg)[..32]",
            keyless: true,
            f: |_, m| Sha512::digest(m)[..32].to_vec(),
        },
        Construction {
            name: "SHA-256(key || msg)",
            keyless: false,
            f: |k, m| Sha256::digest(cat(k, m)).to_vec(),
        },
        Construction {
            name: "SHA-256(msg || key)",
            keyless: false,
            f: |k, m| Sha256::digest(cat(m, k)).to_vec(),
        },
        Construction {
            name: "SHA-256(key || msg || key)",
            keyless: false,
            f: |k, m| Sha256::digest([k, m, k].concat()).to_vec(),
        },
        Construction {
            name: "HMAC-SHA-256(key, msg)",
            keyless: false,
            f: |k, m| hmac_sha256(k, m).to_vec(),
        },
        Construction {
            name: "HMAC-SHA-512(key, msg)[..32]",
            keyless: false,
            f: |k, m| hmac_other::<Sha512>(k, m, 128)[..32].to_vec(),
        },
        // The one that settled `_seals`: the MAC covers the plain digest, not
        // the object.
        Construction {
            name: "HMAC-SHA-256(key, SHA-256(msg))",
            keyless: false,
            f: |k, m| hmac_sha256(k, &Sha256::digest(m)).to_vec(),
        },
        Construction {
            name: "SHA-256(key || SHA-256(msg))",
            keyless: false,
            f: |k, m| Sha256::digest(cat(k, &Sha256::digest(m))).to_vec(),
        },
        Construction {
            name: "SHA-256(SHA-256(msg) || key)",
            keyless: false,
            f: |k, m| Sha256::digest(cat(&Sha256::digest(m), k)).to_vec(),
        },
        Construction {
            name: "HMAC-SHA-256(msg, key)  [args swapped]",
            keyless: false,
            f: |k, m| hmac_sha256(m, k).to_vec(),
        },
        Construction {
            name: "HMAC-SHA-1(key, msg) || HMAC-SHA-1(msg, key)",
            keyless: false,
            f: |k, m| {
                let mut v = hmac_other::<Sha1>(k, m, 64);
                v.extend(hmac_other::<Sha1>(m, k, 64));
                v.truncate(32);
                v
            },
        },
    ]
}

/// Framings of a message: a digest need not cover the object raw.
fn framings(object: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let len_be = (object.len() as u32).to_be_bytes();
    let len_le = (object.len() as u32).to_le_bytes();
    vec![
        ("raw", object.to_vec()),
        ("len_be || obj", [&len_be[..], object].concat()),
        ("len_le || obj", [&len_le[..], object].concat()),
        ("obj || len_be", [object, &len_be[..]].concat()),
    ]
}

// --- the search -----------------------------------------------------------

/// A key candidate, with the recipe that produced it.
struct KeyCandidate {
    recipe: String,
    key: Vec<u8>,
}

/// Builds the key space: the secrets as they are, then their PKCS#12
/// derivations.
///
/// The derivations are the expensive part (up to 200,000 iterations each), so
/// they are computed once and reused across every message and construction.
/// SHA-512 derivations are **not** covered: `Derivation` has no such variant,
/// no `pkcs12_hashfunc` code for it having ever been observed.
fn key_space(ctx: &Context, full: bool) -> Vec<KeyCandidate> {
    let mut keys: Vec<KeyCandidate> = ctx
        .secrets
        .iter()
        .filter(|s| !s.bytes.is_empty())
        .map(|s| KeyCandidate {
            recipe: format!("{} (direct)", s.name),
            key: s.bytes.clone(),
        })
        .collect();

    let derivable: Vec<&Named> = ctx
        .secrets
        .iter()
        .filter(|s| {
            full || matches!(
                s.name.as_str(),
                "archive key"
                    | "secondary key"
                    | "password (UTF-16BE + NUL)"
                    | "00e30300"
                    | "archive key || secondary key"
            )
        })
        .collect();

    for secret in derivable {
        for (purpose, pname) in [
            (Purpose::Key, "ID=1"),
            (Purpose::Iv, "ID=2"),
            (Purpose::Mac, "ID=3"),
        ] {
            for salt in &ctx.salts {
                for &iters in &ctx.iterations {
                    for size in [16usize, 32] {
                        for (hash, hname) in [
                            (Derivation::Pkcs12Sha256, "SHA-256"),
                            (Derivation::Pkcs12Sha1, "SHA-1"),
                        ] {
                            let k = kdf::derive_raw(
                                hash,
                                &secret.bytes,
                                purpose,
                                size,
                                &salt.bytes,
                                iters,
                            );
                            keys.push(KeyCandidate {
                                recipe: format!(
                                    "PKCS#12[{hname}] {pname} size={size} iter={iters} salt={} secret={}",
                                    salt.name, secret.name
                                ),
                                key: k.to_vec(),
                            });
                        }
                    }
                }
            }
        }
    }

    keys
}

/// Keys diversified by `file_id`.
///
/// The format already diversifies the content IV that way (`files_iv XOR
/// file_id`), so a per-entry digest keyed the same way is the natural
/// hypothesis for `00400500`/`00410500`.
fn per_entry_keys(ctx: &Context, file_id: &[u8]) -> Vec<KeyCandidate> {
    let mut out = Vec::new();
    let bases: Vec<&Named> = ctx
        .secrets
        .iter()
        .filter(|s| matches!(s.name.as_str(), "archive key" | "secondary key"))
        .collect();

    let files_iv = ctx
        .secrets
        .iter()
        .find(|s| s.name == "files_iv")
        .map(|s| s.bytes.clone())
        .unwrap_or_default();

    for base in bases {
        let xor: Vec<u8> = base
            .bytes
            .iter()
            .zip(file_id.iter().chain(std::iter::repeat(&0)))
            .map(|(a, b)| a ^ b)
            .collect();
        out.push(KeyCandidate {
            recipe: format!("{} XOR file_id", base.name),
            key: xor,
        });

        if let Ok(b) = oxzed::crypto::block::ecb_encrypt_block(&base.bytes, file_id) {
            out.push(KeyCandidate {
                recipe: format!("AES-ECB({}, file_id)", base.name),
                key: b.to_vec(),
            });
        }
        let iv_xor: Vec<u8> = files_iv
            .iter()
            .zip(file_id.iter().chain(std::iter::repeat(&0)))
            .map(|(a, b)| a ^ b)
            .collect();
        if let Ok(b) = oxzed::crypto::block::ecb_encrypt_block(&base.bytes, &iv_xor) {
            out.push(KeyCandidate {
                recipe: format!("AES-ECB({}, files_iv XOR file_id)", base.name),
                key: b.to_vec(),
            });
        }
        out.push(KeyCandidate {
            recipe: format!("HMAC-SHA-256({}, file_id)", base.name),
            key: hmac_sha256(&base.bytes, file_id).to_vec(),
        });
        out.push(KeyCandidate {
            recipe: format!("HMAC-SHA-256(file_id, {})", base.name),
            key: hmac_sha256(file_id, &base.bytes).to_vec(),
        });
        for purpose in [Purpose::Key, Purpose::Mac] {
            let k = kdf::derive_raw(
                Derivation::Pkcs12Sha256,
                &base.bytes,
                purpose,
                32,
                file_id,
                1,
            );
            out.push(KeyCandidate {
                recipe: format!(
                    "PKCS#12[SHA-256] ID={} iter=1 salt=file_id secret={}",
                    purpose as u8, base.name
                ),
                key: k.to_vec(),
            });
        }
    }
    out
}

/// Tries every (key, message, construction) triple against the targets and
/// returns the ones that reproduce a target exactly.
fn probe(
    objects: &[Named],
    targets: &[(Tag, Vec<u8>)],
    keys: &[KeyCandidate],
    quiet: bool,
) -> Vec<String> {
    let cons = constructions();
    let mut hits = Vec::new();

    let messages: Vec<(String, Vec<u8>)> = objects
        .iter()
        .flat_map(|o| {
            framings(&o.bytes)
                .into_iter()
                .map(move |(f, bytes)| (format!("{} [{f}]", o.name), bytes))
        })
        .collect();

    let mut record = |tag: &Tag, recipe: &str, msg: &str, con: &str| {
        let line = format!("{tag} = {con}  ·  msg = {msg}  ·  key = {recipe}");
        if !quiet {
            println!("    ** MATCH **  {line}");
        }
        hits.push(line);
    };

    for con in cons.iter().filter(|c| c.keyless) {
        for (mname, msg) in &messages {
            let out = (con.f)(&[], msg);
            for (tag, want) in targets {
                if out == *want {
                    record(tag, "(none)", mname, con.name);
                }
            }
        }
    }

    for kc in keys {
        for con in cons.iter().filter(|c| !c.keyless) {
            for (mname, msg) in &messages {
                let out = (con.f)(&kc.key, msg);
                for (tag, want) in targets {
                    if out == *want {
                        record(tag, &kc.recipe, mname, con.name);
                    }
                }
            }
        }
    }

    hits
}

/// Checks whether the two per-entry values follow the **same pair structure**
/// as the seals: `00410500 =? HMAC-SHA-256(seal key, 00400500)`.
///
/// This tests the relation without knowing what `00400500` covers. If it
/// holds, the per-entry values are a (SHA-256, HMAC) pair like the others and
/// only the sealed object is left to find.
fn pair_relation(ctx: &Context) {
    let Some(seal_key) = ctx
        .secrets
        .iter()
        .find(|s| s.name == "secondary key")
        .map(|s| s.bytes.clone())
    else {
        return;
    };

    for e in &ctx.entries {
        let (Some((_, d40)), Some((_, d41))) = (e.digests.first(), e.digests.get(1)) else {
            continue;
        };
        let direct = hmac_sha256(&seal_key, d40);
        let swapped = hmac_sha256(&seal_key, d41);
        println!(
            "  {:<24} 00410500 = HMAC(k, 00400500)? {}   00400500 = HMAC(k, 00410500)? {}",
            e.name,
            if direct.as_slice() == d41.as_slice() {
                "YES"
            } else {
                "no"
            },
            if swapped.as_slice() == d40.as_slice() {
                "YES"
            } else {
                "no"
            },
        );
    }
}

/// Writes the two undocumented streams to disk, for analysis outside this
/// tool. Neither has ever been decoded.
fn save_streams(path: &Path, out: &Path) -> Result<(), Err> {
    use std::io::Read;

    std::fs::create_dir_all(out)?;
    let stem = path
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let mut comp = cfb::CompoundFile::open(std::fs::File::open(path)?)?;
    let entries: Vec<(String, String)> = comp
        .walk()
        .filter(cfb::Entry::is_stream)
        .map(|e| (e.path().to_string_lossy().to_string(), e.name().to_string()))
        .collect();

    for (full, name) in entries {
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let mut buf = Vec::new();
        comp.open_stream(&full)?.read_to_end(&mut buf)?;
        let dest = out.join(format!("{stem}.{safe}.bin"));
        std::fs::write(&dest, &buf)?;
        println!("  {:>8} B  {:?}", buf.len(), full);
    }
    Ok(())
}

fn dump(ctx: &Context) {
    println!("\n=== {} ===", ctx.label);
    println!("  sealed objects:");
    for o in &ctx.objects {
        println!(
            "    {:<28} {:>7} B   SHA-256 {}",
            o.name,
            o.bytes.len(),
            hex::encode(Sha256::digest(&o.bytes))
        );
    }
    println!("  secrets:");
    for s in &ctx.secrets {
        println!(
            "    {:<28} {:>7} B   {}",
            s.name,
            s.bytes.len(),
            hex::encode(&s.bytes)
        );
    }
    println!("  seal digests:");
    for (tag, v) in &ctx.digests {
        println!("    {tag}  {}", hex::encode(v));
    }
    for e in &ctx.entries {
        println!("  entry {:?}:", e.name);
        for o in &e.objects {
            println!("    {:<28} {:>7} B", o.name, o.bytes.len());
        }
        for (tag, v) in &e.digests {
            println!("    {tag}  {}", hex::encode(v));
        }
    }
}

fn main() -> Result<(), Err> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dump_only = args.iter().any(|a| a == "--dump");
    let save_to = args
        .iter()
        .position(|a| a == "--save")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    let full = args.iter().any(|a| a == "--full");

    let flag_values: Vec<&String> = args
        .iter()
        .position(|a| a == "--save")
        .and_then(|i| args.get(i + 1))
        .into_iter()
        .collect();
    let given: Vec<PathBuf> = args
        .iter()
        .filter(|a| !a.starts_with("--") && !flag_values.contains(a))
        .map(PathBuf::from)
        .collect();
    let paths: Vec<PathBuf> = if given.is_empty() {
        ["test1.zed", "test2.zed", "test3.zed", "test4.zed"]
            .iter()
            .map(|n| Path::new("tests/fixtures").join(n))
            .filter(|p| p.exists())
            .collect()
    } else {
        given
    };

    if paths.is_empty() {
        eprintln!(
            "No fixture found. The differential fixtures are not versioned;\n\
             see tests/README.md for how to regenerate them."
        );
        return Ok(());
    }

    if let Some(out) = &save_to {
        println!("Saving the container streams of every fixture:");
        for p in &paths {
            save_streams(p, out)?;
        }
        return Ok(());
    }

    let contexts: Vec<Context> = paths
        .iter()
        .map(|p| load(p, FIXTURE_PASSWORD))
        .collect::<Result<_, _>>()?;

    if dump_only {
        for ctx in &contexts {
            dump(ctx);
        }
        return Ok(());
    }

    // A 32-byte collision does not happen by chance, but a recipe can be right
    // by accident on one archive: a constant reused, two secrets that happen
    // to coincide. So: search on the first archive, then require every hit to
    // hold on the others.
    let (first, rest) = contexts.split_first().expect("at least one archive");
    let keys = key_space(first, full);

    println!("=== Phase 1 · _seals, on {} ===", first.label);
    println!(
        "  {} candidate keys × {} messages × {} constructions",
        keys.len(),
        first.objects.len() * 4,
        constructions().len()
    );
    let mut hits = probe(&first.objects, &first.digests, &keys, false);
    println!("  {} match(es)", hits.len());

    println!("\n=== Phase 2a · do the per-entry values form a pair? ===");
    pair_relation(first);

    println!("\n=== Phase 2b · 00400500 / 00410500, per entry ===");
    let mut entry_hits = Vec::new();
    for e in &first.entries {
        println!("  entry {:?}...", e.name);
        let mut entry_keys = per_entry_keys(first, &e.file_id);
        entry_keys.extend(keys.iter().map(|k| KeyCandidate {
            recipe: k.recipe.clone(),
            key: k.key.clone(),
        }));
        let found = probe(&e.objects, &e.digests, &entry_keys, false);
        if found.is_empty() {
            println!("    no match");
        }
        entry_hits.extend(found);
    }
    if entry_hits.is_empty() {
        println!(
            "\n  The two per-entry values are outside the space explored, including the\n\
             keys diversified by file_id, which this phase covers. What is left:\n\
             - SHA-512 derivations;\n\
             - a message built from several objects at once, or from catalog fields;\n\
             - a secret absent from the archive, i.e. embedded in the client, which\n\
               the `_seals` result makes less likely, the format having kept its key\n\
               material inside the archive there;\n\
             - a value that is not a digest at all: the observations show they\n\
               differ between two archives holding the same file, which a per-archive\n\
               key explains, but so would a random identifier. Randomising them only\n\
               triggers the alteration warning, which is consistent with both."
        );
    }
    hits.extend(entry_hits);

    println!("\n=== Phase 3 · the seal stream's root digest (80300500) ===");
    match &first.root_digest {
        None => println!("  no seal stream, or it does not parse"),
        Some(d) => {
            println!("  target {}", hex::encode(d));
            let targets = vec![(T_SEALSTREAM_DIGEST, d.clone())];
            let mut found = probe(&first.root_objects, &targets, &keys, false);
            // The sealed objects themselves, in case the root covers one of them.
            found.extend(probe(&first.objects, &targets, &keys, false));
            if found.is_empty() {
                println!(
                    "  no match. Candidates not covered: a message built from the\n\
                     container's structure, or one spanning the file streams."
                );
            }
            hits.extend(found);
        }
    }

    for ctx in rest {
        println!("\n=== Re-checking {} ===", ctx.label);
        let keys = key_space(ctx, full);
        let mut also = probe(&ctx.objects, &ctx.digests, &keys, true);
        if let Some(d) = &ctx.root_digest {
            let targets = vec![(T_SEALSTREAM_DIGEST, d.clone())];
            also.extend(probe(&ctx.root_objects, &targets, &keys, true));
            also.extend(probe(&ctx.objects, &targets, &keys, true));
        }
        for e in &ctx.entries {
            let mut entry_keys = per_entry_keys(ctx, &e.file_id);
            entry_keys.extend(keys.iter().map(|k| KeyCandidate {
                recipe: k.recipe.clone(),
                key: k.key.clone(),
            }));
            also.extend(probe(&e.objects, &e.digests, &entry_keys, true));
        }
        let dropped: Vec<&String> = hits.iter().filter(|h| !also.contains(h)).collect();
        if dropped.is_empty() {
            println!("  all {} hits hold", hits.len());
        }
        for h in dropped {
            println!("  DROPPED (not reproduced here): {h}");
        }
    }

    Ok(())
}
