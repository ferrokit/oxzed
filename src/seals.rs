//! The `_seals` integrity property.
//!
//! Each sealed metadata object carries a **pair** of 32-byte digests: the
//! plain SHA-256 of the object *as stored*, then an HMAC-SHA-256 of that
//! SHA-256, keyed by the **secondary key** wrapped in the `801c0600` block.
//!
//! ```text
//! 80120500 = SHA-256(_ctlfile blob)       80130500 = HMAC-SHA-256(k, 80120500)
//! 80140500 = SHA-256(_catalog)            80150500 = HMAC-SHA-256(k, 80140500)
//! 00160500 = SHA-256(prop0005 stream)     00170500 = HMAC-SHA-256(k, 00160500)
//! ```
//!
//! The keyed half was established by enumeration against the four fixtures
//! produced by ZED! FREE 2025.1.14 (`research/seal_search.rs`): one single
//! recipe reproduces all three keyed digests on all four archives, and
//! `tests/seals.rs` keeps that check. The secondary key is used **directly**,
//! with no derivation.
//!
//! It also settles two observations that had stayed unexplained:
//!
//! - why the `801c0600` block is **required**: it carries the only key the
//!   seals use, which is why removing it makes the archive unopenable;
//! - why a `_seals` property **copied verbatim** into a rebuilt archive still
//!   triggers the alteration warning. Rebuilding re-obfuscates the `_ctlfile`
//!   with a fresh IV, so its SHA-256 changes and the copied digests are stale.
//!   No "structural element" is involved, contrary to an earlier supposition.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::mac::hmac_sha256;
use crate::error::{Error, Result};
use crate::tlv::{field, Tag, Tlv};

/// `801c0600` block, which wraps the secondary key.
pub(crate) const T_BLOCK_1C: Tag = Tag::new([0x80, 0x1c, 0x06, 0x00]);
/// The wrapped key itself, AES-CBC with PKCS#7 padding (mode code 102).
pub(crate) const T_WRAPPED_KEY: Tag = Tag::new([0x00, 0xe0, 0x05, 0x00]);
/// IV of that wrapping.
pub(crate) const T_WRAP_IV: Tag = Tag::new([0x00, 0xe2, 0x05, 0x00]);

const T_VERSION: Tag = Tag::new([0x80, 0x10, 0x02, 0x00]);
const T_ALGORITHM: Tag = Tag::new([0x80, 0x11, 0x02, 0x00]);

const T_CTLFILE_SHA: Tag = Tag::new([0x80, 0x12, 0x05, 0x00]);
const T_CTLFILE_MAC: Tag = Tag::new([0x80, 0x13, 0x05, 0x00]);
const T_CATALOG_SHA: Tag = Tag::new([0x80, 0x14, 0x05, 0x00]);
const T_CATALOG_MAC: Tag = Tag::new([0x80, 0x15, 0x05, 0x00]);
const T_PROP0005_SHA: Tag = Tag::new([0x00, 0x16, 0x05, 0x00]);
const T_PROP0005_MAC: Tag = Tag::new([0x00, 0x17, 0x05, 0x00]);

// Fields of the seal stream. Some bytes are those of a `_seals` field above:
// a type only means something inside the structure that holds it.
const T_DATE: Tag = Tag::new([0x80, 0x11, 0x05, 0x00]);
const T_PARAMS: Tag = Tag::new([0x80, 0x12, 0x06, 0x00]);
const T_P1: Tag = Tag::new([0x80, 0x21, 0x02, 0x00]);
const T_SEGMENT_SIZE: Tag = Tag::new([0x80, 0x22, 0x02, 0x00]);
const T_P3: Tag = Tag::new([0x80, 0x23, 0x02, 0x00]);
const T_RECORDS: Tag = Tag::new([0x80, 0x13, 0x06, 0x00]);
const T_ROOT: Tag = Tag::new([0x80, 0x30, 0x05, 0x00]);

/// Value of `80100200` in every observed archive.
const VERSION: u32 = 1;

/// Value of `80110200`. It is an **algorithm identifier**, not a counter:
/// writing 2 makes the client answer "a cryptographic operation cannot be made
/// with this version".
const ALGORITHM: u32 = 3;

/// The secondary key, unwrapped from a **plaintext** `_ctlfile`.
///
/// Its only identified use is keying the seals, hence its place here. The
/// caller supplies the archive key, which wraps it.
pub fn seal_key(ctlfile_plain: &[u8], archive_key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let ctl = Tlv::parse(ctlfile_plain)?;
    let block = ctl
        .get_sub(T_BLOCK_1C)?
        .ok_or(Error::MissingField("801c0600 (secondary key block)"))?;

    let wrapped = block
        .get(T_WRAPPED_KEY)
        .ok_or(Error::MissingField("00e00500 (wrapped secondary key)"))?;
    let iv = block
        .get(T_WRAP_IV)
        .ok_or(Error::MissingField("00e20500 (wrapping IV)"))?;
    let iv: [u8; 16] = iv.try_into().map_err(|_| Error::BadFieldSize {
        field: "00e20500",
        len: iv.len(),
        expected: "16",
    })?;

    let padded = crate::crypto::block::cbc_decrypt(archive_key, &iv, wrapped)?;
    Ok(Zeroizing::new(crate::extract::strip_pkcs7(padded)?))
}

/// The two digests sealing one object: `(SHA-256, HMAC-SHA-256)`.
#[must_use]
pub fn pair(seal_key: &[u8], object: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut sha = [0u8; 32];
    sha.copy_from_slice(&Sha256::digest(object));
    let mac = hmac_sha256(seal_key, &sha);
    (sha, mac)
}

/// Catalog entry field: seal of the file's **content**, before compression.
pub const T_CONTENT_SEAL: Tag = Tag::new([0x00, 0x40, 0x05, 0x00]);
/// Catalog entry field: seal of the file's **stream as stored**, i.e. the
/// compressed then encrypted bytes. This is the one the client checks before
/// it extracts a file.
pub const T_STREAM_SEAL: Tag = Tag::new([0x00, 0x41, 0x05, 0x00]);

/// Size of the blocks a file seal hashes one by one. It equals the encryption
/// chunk size, though the content seal cuts the *plaintext* the same way.
pub const FILE_SEAL_BLOCK: usize = 512;

/// The seal of one file, over `data`: its content or its stored stream.
///
/// ```text
/// h(i)  = SHA-256(i as u64 little-endian || file_id || block i of 512 bytes)
/// seal  = HMAC-SHA-256(seal key, file_id || h(0) xor h(1) xor ...)
/// ```
///
/// The block digests are combined by XOR, which is what lets the client
/// update a seal when it rewrites one block of a large file; the index and
/// the file identifier in each digest keep blocks from being swapped, within
/// a file or across files. Empty data has no block, so the XOR is 32 zero
/// bytes.
///
/// The construction is the one the go-fde/zed project publishes (see the
/// documentation's Sources page). `tests/client_2026.rs` checks both seals of
/// every file of archives that ZED! FREE 2026.3.6 wrote.
#[must_use]
pub fn file_seal(seal_key: &[u8], file_id: &[u8], data: &[u8]) -> [u8; 32] {
    let mut combined = [0u8; 32];
    for (index, block) in data.chunks(FILE_SEAL_BLOCK).enumerate() {
        let mut h = Sha256::new();
        h.update((index as u64).to_le_bytes());
        h.update(file_id);
        h.update(block);
        for (c, b) in combined.iter_mut().zip(h.finalize()) {
            *c ^= b;
        }
    }
    let mut message = Vec::with_capacity(file_id.len() + 32);
    message.extend_from_slice(file_id);
    message.extend_from_slice(&combined);
    hmac_sha256(seal_key, &message)
}

/// Checks one of an entry's seals against the data it should cover.
///
/// [`Verdict::Absent`] when the entry carries none, as in archives older than
/// the seals.
#[must_use]
pub fn check_file_seal(
    seal_key: &[u8],
    file_id: &[u8],
    stored: Option<&[u8]>,
    data: &[u8],
) -> Verdict {
    match stored {
        None => Verdict::Absent,
        Some(s) if s == file_seal(seal_key, file_id, data) => Verdict::Valid,
        Some(_) => Verdict::Altered,
    }
}

/// The seal key of an open archive, or `None` when it has no `801c0600`
/// block.
///
/// `None` does not mean the archive is in order. The block sits in
/// `_ctlfile`, which no password protects: an archive older than the seals
/// has none, and so has one it was removed from. Without the key no seal can
/// be checked, which is [`Defect::NoSealKey`].
pub fn archive_seal_key(
    container: &mut crate::cfb::Container,
    archive_key: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let props = crate::oleps::parse(&container.metadata_stream()?)?;
    let plain = crate::meta::deobfuscate_ctlfile(props.get("_ctlfile")?)?;
    if Tlv::parse(&plain)?.get(T_BLOCK_1C).is_none() {
        return Ok(None);
    }
    seal_key(&plain, archive_key).map(Some)
}

/// Something in an archive, taken as a whole, that does not match its seals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Defect {
    /// The `_ctlfile`, which holds the parameters and the accesses, is not
    /// the one that was sealed.
    Ctlfile,
    /// The `_catalog`, which lists the files, is not the one that was sealed.
    Catalog,
    /// The auxiliary property set is not the one that was sealed.
    Watermark,
    /// The file is not the one its seal stream's root digest covers.
    RootDigest,
    /// The `_seals` property is missing, although the archive has a seal key.
    NoSeals,
    /// The seal stream is missing or cannot be located, so nothing vouches
    /// for the file as a whole. The official client reports such an archive
    /// as altered.
    NoSealStream,
    /// The seal key is missing, so no seal of the archive can be checked:
    /// nothing tells it from one that was modified. That is every archive of
    /// the 2017 format, and any archive the key was removed from, which
    /// takes no password.
    NoSealKey,
}

impl std::fmt::Display for Defect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ctlfile => "the seal of _ctlfile does not match",
            Self::Catalog => "the seal of _catalog does not match",
            Self::Watermark => "the seal of prop0005 does not match",
            Self::RootDigest => "the container does not match the root digest of its seal stream",
            Self::NoSeals => "the _seals property is missing",
            Self::NoSealStream => "the seal stream is missing or cannot be located",
            Self::NoSealKey => "the seal key is missing, so no seal can be checked",
        })
    }
}

/// What, in an archive as a whole, does not match its seals: the objects of
/// `_seals` and the root digest of the seal stream. Empty when everything
/// holds.
///
/// This is the check behind the client's alteration warning. It says the
/// file is not as its last writer left it, not which file inside changed:
/// the [per-file seals](check_file_seal) say that.
///
/// A seal that is missing is a defect like one that does not match:
/// otherwise removing the seals would be the way to hide a change.
pub fn container_defects(path: &std::path::Path, seal_key: &[u8]) -> Result<Vec<Defect>> {
    let mut defects = Vec::new();
    let mut container = crate::cfb::Container::open(path)?;
    let props = crate::oleps::parse(&container.metadata_stream()?)?;

    if let Ok(seals_raw) = props.get("_seals") {
        let prop0005 = match container
            .stream_paths()
            .into_iter()
            .find(|p| p.ends_with("/prop0005"))
        {
            Some(p) => container.read_stream(&p)?,
            None => None,
        };
        let verdicts = verify(
            seals_raw,
            seal_key,
            props.get("_ctlfile")?,
            props.get("_catalog")?,
            prop0005.as_deref(),
        )?;
        let objects = [Defect::Ctlfile, Defect::Catalog, Defect::Watermark];
        for ((_, verdict), defect) in verdicts.into_iter().zip(objects) {
            if verdict == Verdict::Altered {
                defects.push(defect);
            }
        }
    } else {
        defects.push(Defect::NoSeals);
    }

    let file = std::fs::read(path)?;
    let stored = container
        .read_stream(crate::create::SEAL_STREAM)?
        .and_then(|s| stream_root(&s));
    match (find_payload(&file), stored) {
        (Ok(at), Some(stored)) => {
            if stored.as_slice() != root_digest(&file, at, seal_key)?.as_slice() {
                defects.push(Defect::RootDigest);
            }
        }
        _ => defects.push(Defect::NoSealStream),
    }
    Ok(defects)
}

/// Builds the `_seals` property for the objects an archive carries.
///
/// `ctlfile_blob` is the `_ctlfile` **as stored**, obfuscation envelope
/// included, not its plaintext.
///
/// `prop0005` is the stream of the auxiliary property set, when the archive
/// has one. Passing `None` leaves its pair (`00160500`/`00170500`) out rather
/// than sealing an object that is absent.
#[must_use]
pub fn build(
    seal_key: &[u8],
    ctlfile_blob: &[u8],
    catalog: &[u8],
    prop0005: Option<&[u8]>,
) -> Vec<u8> {
    let (ctl_sha, ctl_mac) = pair(seal_key, ctlfile_blob);
    let (cat_sha, cat_mac) = pair(seal_key, catalog);

    let mut out = Vec::new();
    out.extend(field(T_VERSION, &VERSION.to_be_bytes()));
    out.extend(field(T_ALGORITHM, &ALGORITHM.to_be_bytes()));
    out.extend(field(T_CTLFILE_SHA, &ctl_sha));
    out.extend(field(T_CTLFILE_MAC, &ctl_mac));
    out.extend(field(T_CATALOG_SHA, &cat_sha));
    out.extend(field(T_CATALOG_MAC, &cat_mac));
    if let Some(p) = prop0005 {
        let (prop_sha, prop_mac) = pair(seal_key, p);
        out.extend(field(T_PROP0005_SHA, &prop_sha));
        out.extend(field(T_PROP0005_MAC, &prop_mac));
    }
    out
}

/// Recomputes the `_ctlfile` and `_catalog` pairs of an existing `_seals`
/// property, leaving every other field as it is: the `prop0005` pair of an
/// archive the client wrote stays valid as long as that stream is untouched.
pub fn reseal(
    seals_raw: &[u8],
    seal_key: &[u8],
    ctlfile_blob: &[u8],
    catalog: &[u8],
) -> Result<Vec<u8>> {
    let mut seals = Tlv::parse(seals_raw)?;
    let (ctl_sha, ctl_mac) = pair(seal_key, ctlfile_blob);
    let (cat_sha, cat_mac) = pair(seal_key, catalog);
    for (tag, value) in [
        (T_CTLFILE_SHA, ctl_sha),
        (T_CTLFILE_MAC, ctl_mac),
        (T_CATALOG_SHA, cat_sha),
        (T_CATALOG_MAC, cat_mac),
    ] {
        let digest = seals
            .fields
            .iter_mut()
            .find(|f| f.tag == tag)
            .ok_or(Error::MissingField("a _seals digest"))?;
        digest.value = value.to_vec();
    }
    Ok(seals.encode())
}

/// Builds the `~zedCFSTG_PGI_SEAL_STREAM` stream.
///
/// Its layout is decoded: an 8-byte little-endian header (a count and the
/// payload length) then ordinary TLV, the whole padded with zeros to 8,192
/// bytes, of which barely 148 are used.
///
/// ```text
/// 80100200 = 1                 version
/// 80110500 = FILETIME          creation date
/// 80120600 { 80210200 = 1, 80220200 = 0x00100000, 80230200 = 2 }
/// 80130600 { 80100200 = 1, 80120600 { 80300500 = 32-byte root digest } }
/// ```
///
/// `root` may be left all zeros: [`finalize_container`] computes and patches it
/// once the container is written, which is the only order that works: the
/// digest covers the finished file.
#[must_use]
pub fn build_stream(root: &[u8], created_at_filetime: [u8; 8]) -> Vec<u8> {
    /// Size of the stream as the client allocates it, mostly zeros.
    const STREAM_SIZE: usize = 8192;

    let mut params = Vec::new();
    params.extend(field(T_P1, &1u32.to_be_bytes()));
    params.extend(field(T_SEGMENT_SIZE, &(SEGMENT_SIZE as u32).to_be_bytes()));
    params.extend(field(T_P3, &2u32.to_be_bytes()));

    let mut record = Vec::new();
    record.extend(field(T_ROOT, root));

    let mut records = Vec::new();
    records.extend(field(T_VERSION, &1u32.to_be_bytes()));
    records.extend(field(T_PARAMS, &record));

    let mut payload = Vec::new();
    payload.extend(field(T_VERSION, &1u32.to_be_bytes()));
    payload.extend(field(T_DATE, &created_at_filetime));
    payload.extend(field(T_PARAMS, &params));
    payload.extend(field(T_RECORDS, &records));

    let mut out = Vec::with_capacity(STREAM_SIZE);
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out.resize(STREAM_SIZE, 0);
    out
}

/// Byte the client writes over the seal stream's payload before hashing the
/// container, so that the digest does not cover itself.
///
/// Not zero, not `0xff`: `0xa5`, over the 148 bytes of the payload, as the
/// go-fde/zed project also describes. With it, `tests/seals.rs` reproduces
/// the root digest of the client's archives.
pub const MASK: u8 = 0xa5;

/// Size of the payload the mask covers: the 8-byte header plus 140 bytes of
/// TLV.
pub const PAYLOAD_LEN: usize = 148;

/// Offset of the root digest inside the payload.
const ROOT_OFFSET: usize = 116;

/// Offset of the `80110500` date value inside the payload.
const DATE_OFFSET: usize = 28;

/// The root digest of a `~zedCFSTG_PGI_SEAL_STREAM`, if it parses.
///
/// Extracts the stored value; [`root_digest`] computes what it should be.
pub fn stream_root(seal_stream: &[u8]) -> Option<Vec<u8>> {
    // 8-byte little-endian header, whose second word is the length of the
    // TLV that follows. The rest of the stream is filler: a change in it is
    // the root digest's to catch, not a reason to lose the stream.
    let len = u32::from_le_bytes(seal_stream.get(4..8)?.try_into().ok()?) as usize;
    let payload = seal_stream.get(8..8usize.checked_add(len)?)?;
    let tlv = Tlv::parse(payload).ok()?;
    let records = tlv.get_sub(T_RECORDS).ok()??;
    let params = records.get_sub(T_PARAMS).ok()??;
    params.get(T_ROOT).map(<[u8]>::to_vec)
}

/// Size of the segments the container is hashed in: 1 MiB, the value of the
/// stream's `80220200` parameter.
pub const SEGMENT_SIZE: usize = 0x0010_0000;

/// The seal stream's root digest, computed over a whole container.
///
/// ```text
/// root = HMAC-SHA-256(seal key, SHA-256(segment 0) || SHA-256(segment 1) || ... || date)
/// ```
///
/// The container is hashed **as a file**, every byte of it, which is why a
/// rebuilt archive is rejected however faithfully its blobs are copied: the
/// sector layout differs. The seal stream's own payload is masked with
/// [`MASK`] so the digest does not cover itself, and the date is the stream's
/// `80110500` field, which binds the digest to the moment it was taken.
///
/// The file is cut into [`SEGMENT_SIZE`] pieces, the last one shorter, and
/// each is hashed on its own. There is still **one** stored digest whatever
/// the size: the segment hashes are concatenated into the HMAC's message, they
/// are not stored. A container under 1 MiB has a single segment, and the
/// formula reduces to `HMAC(key, SHA-256(container) || date)`.
///
/// The single-segment form is verified on all four fixtures of ZED! FREE
/// 2025.1.14 by `tests/seals.rs`. The multi-segment form was established against ZED! FREE
/// 2026.3.6 used as an oracle: it refuses a stream holding several digests
/// ("Data encoding error"), reports an alteration for a hash of the whole
/// file, for a hash of the concatenated segment hashes and for per-segment
/// HMACs, and accepts this one silently, on two and on three segments. A 3 MB
/// archive created in that client then showed it writes the same digest,
/// which `tests/client_2026.rs` checks.
pub fn root_digest(container: &[u8], payload_at: usize, seal_key: &[u8]) -> Result<[u8; 32]> {
    let end = payload_at
        .checked_add(PAYLOAD_LEN)
        .filter(|e| *e <= container.len())
        .ok_or(Error::MissingField(
            "seal stream payload inside the container",
        ))?;

    let date: [u8; 8] = container[payload_at + DATE_OFFSET..payload_at + DATE_OFFSET + 8]
        .try_into()
        .map_err(|_| Error::MissingField("80110500 (seal stream date)"))?;

    let mut masked = container.to_vec();
    masked[payload_at..end].fill(MASK);

    let mut message = Vec::with_capacity(masked.len().div_ceil(SEGMENT_SIZE) * 32 + 8);
    for segment in masked.chunks(SEGMENT_SIZE) {
        message.extend_from_slice(&Sha256::digest(segment));
    }
    message.extend_from_slice(&date);
    Ok(hmac_sha256(seal_key, &message))
}

/// Finds the seal stream payload a container carries, by the bytes
/// [`build_stream`] always writes at its start.
///
/// Searching beats computing the MS-CFB sector: the writer may place the
/// stream anywhere, and the 20-byte prefix is specific enough that a second
/// match means the container is not one of ours.
pub fn find_payload(container: &[u8]) -> Result<usize> {
    let mut prefix = Vec::with_capacity(20);
    prefix.extend_from_slice(&1u32.to_le_bytes());
    prefix.extend_from_slice(&140u32.to_le_bytes());
    prefix.extend_from_slice(&T_VERSION.0);
    prefix.extend_from_slice(&4u32.to_be_bytes());
    prefix.extend_from_slice(&1u32.to_be_bytes());

    let mut found = None;
    for (i, w) in container.windows(prefix.len()).enumerate() {
        if w == prefix.as_slice() {
            if found.is_some() {
                return Err(Error::Damaged(
                    "several seal stream payloads in the container".into(),
                ));
            }
            found = Some(i);
        }
    }
    found.ok_or(Error::MissingField("seal stream payload"))
}

/// Computes the root digest of a written container and patches it in.
///
/// Must run **after** the container is complete: the digest covers the file.
/// Patching only the 32 digest bytes changes nothing the digest sees, since
/// they sit inside the masked payload, which is what makes the scheme
/// self-consistent rather than circular.
pub fn finalize_container(path: &std::path::Path, seal_key: &[u8]) -> Result<()> {
    let mut container = std::fs::read(path)?;
    let at = find_payload(&container)?;
    let root = root_digest(&container, at, seal_key)?;
    container[at + ROOT_OFFSET..at + ROOT_OFFSET + 32].copy_from_slice(&root);
    std::fs::write(path, &container)?;
    Ok(())
}

/// Result of checking one sealed object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// Both digests match: the object is the one the creator sealed.
    Valid,
    /// The object was modified, or the seals were not recomputed.
    Altered,
    /// No seal covers this object in this archive.
    Absent,
}

/// Checks the seals of an archive's objects.
///
/// Returns one verdict per sealed object, in the order
/// `_ctlfile`, `_catalog`, `prop0005`. `prop0005` is reported `Absent` when the
/// caller does not supply it, which is the case for an archive oxzed produced
/// without a [`Template`](crate::create::Template).
pub fn verify(
    seals_raw: &[u8],
    seal_key: &[u8],
    ctlfile_blob: &[u8],
    catalog: &[u8],
    prop0005: Option<&[u8]>,
) -> Result<[(&'static str, Verdict); 3]> {
    let seals = Tlv::parse(seals_raw)?;

    let check = |sha_tag: Tag, mac_tag: Tag, object: Option<&[u8]>| -> Verdict {
        let (Some(object), Some(want_sha), Some(want_mac)) =
            (object, seals.get(sha_tag), seals.get(mac_tag))
        else {
            return Verdict::Absent;
        };
        let (sha, mac) = pair(seal_key, object);
        if sha == want_sha && mac == want_mac {
            Verdict::Valid
        } else {
            Verdict::Altered
        }
    };

    Ok([
        (
            "_ctlfile",
            check(T_CTLFILE_SHA, T_CTLFILE_MAC, Some(ctlfile_blob)),
        ),
        (
            "_catalog",
            check(T_CATALOG_SHA, T_CATALOG_MAC, Some(catalog)),
        ),
        ("prop0005", check(T_PROP0005_SHA, T_PROP0005_MAC, prop0005)),
    ])
}
