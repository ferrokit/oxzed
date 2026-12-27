//! Archive creation.
//!
//! The official client opens the archives produced here **without reporting an
//! alteration**, which is the condition under which it would set them
//! read-only. Three layers are checked against it:
//!
//! - encryption reproduces its streams byte for byte (`tests/roundtrip.rs`);
//! - the `_seals` digests are the ones it writes (`tests/seals.rs`);
//! - the seal stream, whose root digest covers the whole container, likewise,
//!   see [`crate::seals`] for the formula and how it was established.
//!
//! The seal stream is emitted by default. Without it the client reports an
//! alteration, so [`Options::seal_stream`] exists to reproduce that older
//! behaviour, not as a setting worth changing.
//!
//! A [`Template`] read from a reference archive adds the auxiliary property
//! set, which makes the third seal pair computable: six digests rather than
//! four. The client does not require it, tested both ways.
//!
//! Not covered: access by RSA certificate is not implemented, and no AES-256
//! archive produced by an official client was available for comparison, though
//! the client opens and extracts ours. All of it rests on two versions of the
//! free client, ZED! FREE 2025.1.14 and 2026.3.6.

use std::io::Write;
use std::path::Path;

use zeroize::Zeroizing;

use crate::crypto::kdf;
use crate::crypto::{self, EncryptionMode, HashFunc};
use crate::error::{Error, Result};
use crate::meta::{T_ACCESSLIST, T_ARCHIVE_EXTRAPROPS, T_FILEPROPS, T_PASSWORDUSER};
use crate::tlv::Tag;

/// Archive key size.
///
/// ZED! FREE only emits AES-128, but can read AES-256. The size is not a
/// setting of its user interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySize {
    Aes128,
    Aes256,
}

impl KeySize {
    /// Size in bytes, as written in `encryption_strength`.
    pub fn bytes(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 => 32,
        }
    }
}

/// Parameters taken from what ZED! FREE 2025.1 produces.
///
/// These iteration counts are those observed on `tests/fixtures/test1.zed`,
/// and ZED! FREE 2026.3.6 writes the same ones.
const PBE_ITER: u32 = 100_000;
const PBA_ITER: u32 = 200_000;
const MODE: EncryptionMode = EncryptionMode::CbcCts;
const MODE_CODE: u32 = 104;

/// A file to put in the archive.
pub struct Input {
    pub name: String,
    pub data: Vec<u8>,
    /// When the file was last modified, as a Unix timestamp: recorded as
    /// its last-write date, as the client does. `None` records the moment
    /// it is added.
    pub modified: Option<i64>,
}

/// Fills a buffer with random bytes.
///
/// The system source can theoretically fail; the error is propagated rather
/// than producing an archive with predictable keys.
fn fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Rng(e.to_string()))
}

/// Encodes a TLV field.
pub(crate) fn tlv(tag: Tag, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + value.len());
    out.extend_from_slice(&tag.0);
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Windows FILETIME from a Unix timestamp.
fn filetime(unix: i64) -> [u8; 8] {
    const EPOCH_DELTA: i64 = 11_644_473_600;
    // A date before 1601 has no FILETIME: it is recorded as that origin.
    (((unix + EPOCH_DELTA).max(0) as u64).saturating_mul(10_000_000)).to_le_bytes()
}

pub(crate) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Builds a `passworduser` entry wrapping `archive_key`.
///
/// Exposed so that the `examples/rebuild.rs` diagnostic tool can replace the
/// access list of a real archive with ours, and thus isolate where a rejection
/// by the official client comes from.
pub fn build_password_access(
    login: &str,
    password: &str,
    archive_key: &[u8],
    created_at: i64,
) -> Result<Vec<u8>> {
    build_password_access_with(HashFunc::Sha256, login, password, archive_key, created_at)
}

/// Same, under the chosen password derivation.
///
/// Two fields follow the derivation, as observed on what each client writes:
///
/// | | `80750200` | `80780200` |
/// |---|---|---|
/// | ZED! FREE 2025.1.14, PKCS#12 SHA-256 | 12 | 22 |
/// | ZED! FREE 2026.3.6, PBKDF2 HMAC-SHA-512 | 43 | 43 |
///
/// PKCS#12 SHA-1 is a derivation the format can express and oxzed can read,
/// but no client was seen writing it, so it is refused here.
pub fn build_password_access_with(
    derivation: HashFunc,
    login: &str,
    password: &str,
    archive_key: &[u8],
    created_at: i64,
) -> Result<Vec<u8>> {
    build_password_access_as(derivation, login, password, archive_key, created_at, true)
}

/// Same, choosing whether the access administers the archive.
///
/// The access an archive is created with carries `priv1` = 1 and `00830200`
/// = 2. A user the client adds afterwards carries neither field, as observed
/// on an archive ZED! FREE 2026.3.6 gave a second password access.
pub fn build_password_access_as(
    derivation: HashFunc,
    login: &str,
    password: &str,
    archive_key: &[u8],
    created_at: i64,
    admin: bool,
) -> Result<Vec<u8>> {
    let (field_75, hashfunc_code): (u32, u32) = match derivation {
        HashFunc::Sha256 => (12, 22),
        HashFunc::Pbkdf2Sha512 => (43, 43),
        HashFunc::Sha1 => {
            return Err(Error::UnsupportedValue {
                field: "pkcs12_hashfunc",
                value: 21,
            });
        }
    };

    let mut pbe_salt = [0u8; 8];
    fill(&mut pbe_salt)?;
    let mut pba_salt = [0u8; 8];
    fill(&mut pba_salt)?;

    let derived = kdf::password_keys(
        derivation,
        password,
        archive_key.len(),
        8,
        &pbe_salt,
        PBE_ITER,
        &pba_salt,
        PBA_ITER,
    );
    let pba_checksum = derived.verifier;
    let user_iv = derived.iv;
    let user_key = derived.key;

    // The archive key is the only element padded with PKCS#7.
    let mut padded = Zeroizing::new(archive_key.to_vec());
    let pad = 16 - (padded.len() % 16);
    padded.extend(std::iter::repeat_n(pad as u8, pad));
    let files_key_ciphertext = crypto::block::cbc_encrypt(&user_key, &user_iv, &padded)?;

    let mut access = Vec::new();
    access.extend(tlv(Tag::new([0x80, 0x71, 0x04, 0x00]), &utf16(login)));
    // login_md5: MD5 of the login encoded in UTF-16LE, without a trailing NUL.
    // A documented field that the spec presents as a mere index; it is in fact
    // **required**: without it, the official client rejects the archive
    // before even asking for the password.
    {
        use md5::Digest;
        access.extend(tlv(
            Tag::new([0x80, 0x72, 0x03, 0x00]),
            &md5::Md5::digest(utf16(login)),
        ));
    }
    if admin {
        access.extend(tlv(Tag::new([0x80, 0x7e, 0x01, 0x00]), &[1])); // priv1: admin
        access.extend(tlv(Tag::new([0x00, 0x83, 0x02, 0x00]), &2u32.to_be_bytes()));
    }
    access.extend(tlv(
        Tag::new([0x80, 0x74, 0x05, 0x00]),
        &files_key_ciphertext,
    ));
    access.extend(tlv(
        Tag::new([0x80, 0x75, 0x02, 0x00]),
        &field_75.to_be_bytes(),
    ));
    access.extend(tlv(Tag::new([0x80, 0x76, 0x05, 0x00]), &pbe_salt));
    access.extend(tlv(
        Tag::new([0x80, 0x77, 0x02, 0x00]),
        &PBE_ITER.to_be_bytes(),
    ));
    access.extend(tlv(
        Tag::new([0x80, 0x78, 0x02, 0x00]),
        &hashfunc_code.to_be_bytes(),
    ));
    access.extend(tlv(Tag::new([0x80, 0x79, 0x05, 0x00]), &pba_checksum));
    access.extend(tlv(Tag::new([0x80, 0x7a, 0x05, 0x00]), &pba_salt));
    access.extend(tlv(
        Tag::new([0x80, 0x7b, 0x02, 0x00]),
        &PBA_ITER.to_be_bytes(),
    ));
    access.extend(tlv(
        Tag::new([0x80, 0x7c, 0x02, 0x00]),
        &102u32.to_be_bytes(),
    ));
    access.extend(tlv(
        Tag::new([0x00, 0x84, 0x05, 0x00]),
        &filetime(created_at),
    ));

    Ok(tlv(T_PASSWORDUSER, &access))
}

/// The **auxiliary property set** of a reference archive, copied verbatim.
///
/// `CONTENTS` and `prop0005` are byte-identical in every fixture and carry high
/// entropy: a watermark blob the client produces once, not something derived
/// per archive, and so not something that can be built from scratch. It is
/// almost certainly specific to the installation that created it, which is why
/// it is **read from the user's own archive** rather than shipped with oxzed:
/// embedding one would redistribute someone's watermark, and it would be the
/// wrong one anyway.
///
/// With a template, the `prop0005` seal pair becomes computable, so all six
/// `_seals` digests are emitted rather than four. The client does not require
/// it: that was tested both ways.
pub struct Template {
    /// Path of the auxiliary storage, e.g. `\u{5}Rydaaaqa...`.
    pub aux_storage: String,
    /// Its `CONTENTS` stream.
    pub contents: Vec<u8>,
    /// Its `prop0005` stream, the object the third seal pair covers.
    pub prop0005: Vec<u8>,
    /// Root digest of the reference's seal stream, if it has one.
    pub seal_root: Option<Vec<u8>>,
}

impl Template {
    /// Reads the auxiliary property set and the seal root of a reference
    /// archive. Needs no password: none of this is encrypted with the archive
    /// key.
    pub fn read(path: &Path) -> Result<Self> {
        let mut container = crate::cfb::Container::open(path)?;
        let paths = container.stream_paths();

        let find = |needle: &str| -> Option<String> {
            paths.iter().find(|p| p.ends_with(needle)).cloned()
        };
        let prop_path = find("/prop0005").ok_or(Error::MissingStream(
            "prop0005 (auxiliary property set) in the reference archive".into(),
        ))?;
        let contents_path = find("/CONTENTS").ok_or(Error::MissingStream(
            "CONTENTS (auxiliary property set) in the reference archive".into(),
        ))?;

        // The storage is the parent of `prop0005`.
        let aux_storage = prop_path
            .rsplit_once('/')
            .map(|(parent, _)| parent.to_string())
            .filter(|p| !p.is_empty())
            .ok_or(Error::MissingStream(
                "auxiliary storage in the reference archive".into(),
            ))?;

        let mut read = |p: &str| -> Result<Vec<u8>> {
            container
                .read_stream(p)?
                .ok_or_else(|| Error::MissingStream(p.to_string()))
        };
        let prop0005 = read(&prop_path)?;
        let contents = read(&contents_path)?;

        let seal_root = find(SEAL_STREAM)
            .and_then(|p| container.read_stream(&p).ok().flatten())
            .and_then(|s| crate::seals::stream_root(&s));

        Ok(Template {
            aux_storage,
            contents,
            prop0005,
            seal_root,
        })
    }
}

/// Name of the seal stream, at the container's root.
pub const SEAL_STREAM: &str = "~zedCFSTG_PGI_SEAL_STREAM";

/// What to put in an archive beyond the minimum oxzed can build alone.
///
/// The fields exist so that the official client's reaction can be bisected
/// **one variable at a time**. That bisection is done: the client requires the
/// seal stream and does not require the auxiliary property set.
pub struct Options {
    pub login: String,
    pub key_size: KeySize,
    /// Password derivation of the access entry.
    ///
    /// [`HashFunc::Sha256`] by default, what ZED! FREE 2025.1.14 writes and
    /// what 2026.3.6 still reads. [`HashFunc::Pbkdf2Sha512`] is what 2026.3.6
    /// writes itself; an older client is not expected to read it.
    pub derivation: HashFunc,
    /// Auxiliary property set and seal root, copied from a reference archive.
    pub template: Option<Template>,
    /// Emit the seal stream, sealed over the finished container.
    ///
    /// On by default: without it the official client reports an alteration and
    /// opens the archive read-only, which defeats the point of writing one.
    /// Nothing in the command line turns it off: it exists for the tests that
    /// compare both behaviours.
    #[doc(hidden)]
    pub seal_stream: bool,
    /// Store names [`extract::safe_filename`](crate::extract::safe_filename)
    /// refuses, such as `../x`. Off by default, and nothing in the command
    /// line turns it on: it exists to build the hostile archives the
    /// extraction tests need.
    #[doc(hidden)]
    pub unchecked_names: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            login: "user".into(),
            key_size: KeySize::Aes128,
            derivation: HashFunc::Sha256,
            template: None,
            seal_stream: true,
            unchecked_names: false,
        }
    }
}

/// Creates a password-protected archive, in AES-128.
///
/// This is the only size the available oracle produces; see [`create_with`]
/// for AES-256.
pub fn create(path: &Path, login: &str, password: &str, inputs: &[Input]) -> Result<()> {
    create_with(path, login, password, inputs, KeySize::Aes128)
}

/// Creates an archive with the requested key size.
///
/// **AES-256 is not validated against an archive produced by an official
/// client**: the reference client is limited to 128 bits. It is checked by
/// round trip, and by reading back in the official client, which can read
/// what it cannot write.
pub fn create_with(
    path: &Path,
    login: &str,
    password: &str,
    inputs: &[Input],
    key_size: KeySize,
) -> Result<()> {
    create_full(
        path,
        password,
        inputs,
        &Options {
            login: login.to_string(),
            key_size,
            ..Options::default()
        },
    )
}

/// Creates an archive with every option, including the material copied from a
/// reference archive.
///
/// Every input lands at the archive's root, so two inputs with the same name
/// are refused: the archive would hold two entries no file system can restore
/// side by side, and extracting it would silently keep only one.
pub fn create_full(path: &Path, password: &str, inputs: &[Input], opts: &Options) -> Result<()> {
    check_login(&opts.login)?;
    if !opts.unchecked_names {
        check_input_names(inputs)?;
    }
    let mut names = std::collections::HashSet::with_capacity(inputs.len());
    for input in inputs {
        if !names.insert(input.name.as_str()) {
            return Err(Error::DuplicateName(input.name.clone()));
        }
    }

    let login = opts.login.as_str();
    let key_size = opts.key_size;
    let strength = key_size.bytes();

    let mut archive_key = Zeroizing::new(vec![0u8; strength]);
    fill(&mut archive_key)?;
    let mut files_iv = [0u8; 16];
    fill(&mut files_iv)?;

    let now = now_unix();
    let accesslist =
        build_password_access_with(opts.derivation, login, password, &archive_key, now)?;

    // --- global properties ------------------------------------------------
    // Fields undocumented by the 2017 spec, present in every 2025 archive.
    // Their semantics are unknown; scalar values are copied as is from the
    // oracle, and the 16-byte fields look like archive identifiers and are
    // therefore drawn at random.
    let mut archive_guid = [0u8; 16];
    fill(&mut archive_guid)?;
    let mut unknown_0825 = [0u8; 16];
    fill(&mut unknown_0825)?;

    let mut props = Vec::new();
    props.extend(tlv(Tag::new([0x00, 0x22, 0x03, 0x00]), &archive_guid));
    props.extend(tlv(Tag::new([0x00, 0x23, 0x04, 0x00]), &utf16("(none)")));
    props.extend(tlv(Tag::new([0x80, 0x25, 0x03, 0x00]), &unknown_0825));
    props.extend(tlv(
        Tag::new([0x80, 0x27, 0x02, 0x00]),
        &MODE_CODE.to_be_bytes(),
    ));
    props.extend(tlv(
        Tag::new([0x80, 0x26, 0x02, 0x00]),
        &(strength as u32).to_be_bytes(),
    ));
    props.extend(tlv(Tag::new([0x80, 0x28, 0x05, 0x00]), &files_iv));
    props.extend(tlv(Tag::new([0x80, 0x29, 0x02, 0x00]), &6u32.to_be_bytes()));

    let mut extra = Vec::new();
    extra.extend(tlv(
        Tag::new([0x00, 0xc0, 0x04, 0x00]),
        &utf16("{00000014-A810-3CA8-8868-36F59DEFD14D}"),
    ));
    extra.extend(tlv(Tag::new([0x00, 0xc4, 0x05, 0x00]), &filetime(now)));
    // Two constants, not checksums: two archives created independently by the
    // oracle carry exactly the same values.
    extra.extend(tlv(
        Tag::new([0x00, 0xc8, 0x02, 0x00]),
        &0xd687_e9dcu32.to_be_bytes(),
    ));
    extra.extend(tlv(
        Tag::new([0x00, 0xc9, 0x02, 0x00]),
        &0x0000_0678u32.to_be_bytes(),
    ));

    // Block 801c0600, undocumented by the 2017 spec: a **secondary key wrapped
    // with the archive key**, in AES-CBC with PKCS#7 padding (code 102) and the
    // IV of field 00e20500. Deduced by decrypting the oracle's field with the
    // archive key: the resulting padding is exactly 16 x 0x10, which is no
    // coincidence, on two distinct archives. Removed from a real archive, the
    // block makes the archive unopenable. Field 00e30300 remains opaque:
    // randomising it only triggers the alteration warning.
    // In AES-256, the size of this secondary key (hence 00e40200) follows that
    // of the archive key: this is an **extrapolation**: the oracle only showed
    // the 128-bit case, where both are 16.
    let mut seal_key = Zeroizing::new(vec![0u8; strength]);
    fill(&mut seal_key)?;
    let mut seal_iv = [0u8; 16];
    fill(&mut seal_iv)?;
    let mut seal_id = [0u8; 16];
    fill(&mut seal_id)?;

    let mut padded_seal = Zeroizing::new(seal_key.to_vec());
    let p = 16 - (padded_seal.len() % 16);
    padded_seal.extend(std::iter::repeat_n(p as u8, p));
    let wrapped = crypto::block::cbc_encrypt(&archive_key, &seal_iv, &padded_seal)?;

    let mut block1c = Vec::new();
    block1c.extend(tlv(Tag::new([0x00, 0xe0, 0x05, 0x00]), &wrapped));
    block1c.extend(tlv(
        Tag::new([0x00, 0xe1, 0x02, 0x00]),
        &102u32.to_be_bytes(),
    ));
    block1c.extend(tlv(Tag::new([0x00, 0xe2, 0x05, 0x00]), &seal_iv));
    block1c.extend(tlv(Tag::new([0x00, 0xe3, 0x03, 0x00]), &seal_id));
    block1c.extend(tlv(
        Tag::new([0x00, 0xe4, 0x02, 0x00]),
        &(strength as u32).to_be_bytes(),
    ));

    // Block 001d0600: three constants, not counters: two oracle archives, one
    // with three files and the other with a single one, carry the same values
    // 3, 3 and 52.
    let mut block1d = Vec::new();
    block1d.extend(tlv(Tag::new([0x00, 0xf0, 0x02, 0x00]), &3u32.to_be_bytes()));
    block1d.extend(tlv(Tag::new([0x00, 0xf1, 0x02, 0x00]), &3u32.to_be_bytes()));
    block1d.extend(tlv(
        Tag::new([0x00, 0xf2, 0x02, 0x00]),
        &52u32.to_be_bytes(),
    ));

    let mut ctlfile = Vec::new();
    ctlfile.extend(tlv(Tag::new([0x80, 0x10, 0x02, 0x00]), &2u32.to_be_bytes()));
    ctlfile.extend(tlv(T_FILEPROPS, &props));
    ctlfile.extend(tlv(T_ACCESSLIST, &accesslist));
    ctlfile.extend(tlv(T_ARCHIVE_EXTRAPROPS, &extra));
    ctlfile.extend(tlv(Tag::new([0x80, 0x1c, 0x06, 0x00]), &block1c));
    ctlfile.extend(tlv(Tag::new([0x00, 0x1d, 0x06, 0x00]), &block1d));

    // --- catalog and content streams -------------------------------------
    // `_catalog` header, absent from the 2017 spec, which only describes a
    // sequence of `fileprops`. The five fields are constant: two oracle
    // archives, one with three files and the other with a single one, carry
    // exactly the same values, including 00140200 = 3, which is therefore not
    // an entry counter. Without this header, the client accepts the password
    // and then fails reading the catalog ("Data encoding error (code 5)").
    let mut catalog = Vec::new();
    catalog.extend(tlv(Tag::new([0x80, 0x10, 0x02, 0x00]), &2u32.to_be_bytes()));
    catalog.extend(tlv(Tag::new([0x00, 0x12, 0x01, 0x00]), &[1]));
    catalog.extend(tlv(Tag::new([0x00, 0x13, 0x01, 0x00]), &[0]));
    catalog.extend(tlv(Tag::new([0x00, 0x14, 0x02, 0x00]), &3u32.to_be_bytes()));
    catalog.extend(tlv(Tag::new([0x00, 0x15, 0x01, 0x00]), &[1]));

    let mut streams: Vec<(String, Vec<u8>)> = Vec::new();

    for input in inputs {
        let file = new_file(
            MODE,
            &archive_key,
            &seal_key,
            &files_iv,
            &input.name,
            &halfanon(input, inputs),
            &input.data,
            now,
            input.modified,
        )?;
        catalog.extend(file.entry);
        streams.push((file.stream_name, file.stream));
    }

    let ctl_blob = crate::meta::obfuscate_ctlfile(&ctlfile)?;

    // `_seals`: each sealed object carries a pair: the SHA-256 of the blob as
    // stored, then an HMAC-SHA-256 of that SHA-256 keyed by the secondary key
    // of the `801c0600` block, which is the key's only identified use.
    // See `crate::seals` for how that derivation was established.
    // With a template, the auxiliary property set is present, so its pair is
    // computable too and all six digests are correct.
    let prop0005 = opts.template.as_ref().map(|t| t.prop0005.as_slice());
    let seals = crate::seals::build(&seal_key, &ctl_blob, &catalog, prop0005);

    let metadata = crate::oleps::build_with_seals(&ctl_blob, &catalog, Some(&seals))?;

    // The root digest covers the finished file, so the stream goes out with a
    // zero placeholder and is sealed afterwards.
    let seal_stream = opts
        .seal_stream
        .then(|| crate::seals::build_stream(&[0u8; 32], filetime(now)));

    write_container(
        path,
        &metadata,
        &streams,
        opts.template.as_ref(),
        seal_stream.as_deref(),
    )?;

    if opts.seal_stream {
        crate::seals::finalize_container(path, &seal_key)?;
    }
    Ok(())
}

/// A file ready to be put in an archive: its catalog entry and its stream.
pub(crate) struct NewFile {
    /// The `fileprops` field, tag and length included.
    pub entry: Vec<u8>,
    pub stream_name: String,
    /// The content, compressed then encrypted.
    pub stream: Vec<u8>,
}

/// Builds the catalog entry and the stream of one file at the archive's root.
#[allow(clippy::too_many_arguments)]
pub(crate) fn new_file(
    mode: EncryptionMode,
    archive_key: &[u8],
    seal_key: &[u8],
    files_iv: &[u8; 16],
    name: &str,
    halfanon: &str,
    data: &[u8],
    now: i64,
    modified: Option<i64>,
) -> Result<NewFile> {
    let mut file_id = [0u8; 16];
    fill(&mut file_id)?;
    // The last byte is zero, as in every archive of the client: only the
    // first fifteen name the stream, thirty hexadecimal characters, under
    // the 31-character limit of MS-CFB directory entries.
    file_id[15] = 0;

    let mut iv = *files_iv;
    for (b, k) in iv.iter_mut().zip(file_id) {
        *b ^= k;
    }

    let name_ct = mode.encrypt(archive_key, &iv, &utf16(name))?;

    let mut e = Vec::new();
    e.extend(tlv(Tag::new([0x80, 0x30, 0x05, 0x00]), &file_id));
    e.extend(tlv(Tag::new([0x00, 0x37, 0x05, 0x00]), &[0u8; 16]));
    e.extend(tlv(Tag::new([0x80, 0x31, 0x04, 0x00]), &utf16(halfanon)));
    e.extend(tlv(
        Tag::new([0x80, 0x33, 0x05, 0x00]),
        &(data.len() as u64).to_le_bytes(),
    ));
    e.extend(tlv(Tag::new([0x80, 0x34, 0x05, 0x00]), &filetime(now)));
    e.extend(tlv(
        Tag::new([0x80, 0x35, 0x05, 0x00]),
        &filetime(modified.unwrap_or(now)),
    ));
    e.extend(tlv(Tag::new([0x80, 0x36, 0x05, 0x00]), &filetime(now)));
    e.extend(tlv(Tag::new([0x00, 0x38, 0x05, 0x00]), &name_ct));
    e.extend(tlv(Tag::new([0x00, 0x39, 0x05, 0x00]), &[0]));

    // zlib, then encryption in 512-byte chunks.
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data)?;
    let compressed = enc.finish()?;

    let mut stream = Vec::with_capacity(compressed.len());
    for (n, chunk) in compressed.chunks(crypto::stream::CHUNK).enumerate() {
        let civ = crypto::stream::chunk_iv(archive_key, &iv, n as u64)?;
        stream.extend(mode.encrypt(archive_key, &civ, chunk)?);
    }

    // The entry's two seals: one over the content, one over the stream as
    // stored. The client checks the second before extracting a file, and
    // refuses with "corrupted encrypted container" when it does not match.
    e.extend(tlv(
        crate::seals::T_CONTENT_SEAL,
        &crate::seals::file_seal(seal_key, &file_id, data),
    ));
    e.extend(tlv(
        crate::seals::T_STREAM_SEAL,
        &crate::seals::file_seal(seal_key, &file_id, &stream),
    ));

    let entry = crate::meta::Entry {
        file_id: file_id.to_vec(),
        parent_id: vec![0; 16],
        halfanon: None,
        filename_ciphertext: Vec::new(),
        size: None,
        last_write: None,
        is_dir: false,
        content_seal: None,
        stream_seal: None,
    };
    let stream_name = entry
        .stream_name()
        .ok_or_else(|| Error::MalformedTlv("invalid file_id".into()))?;

    Ok(NewFile {
        entry: tlv(T_FILEPROPS, &e),
        stream_name,
        stream,
    })
}

/// Half-anonymized name: `File<n>.<ext>`, numbered per extension, as the
/// official client does.
fn halfanon(input: &Input, all: &[Input]) -> String {
    let ext = input.name.rsplit_once('.').map_or("", |(_, e)| e);
    let n = all
        .iter()
        .take_while(|o| !std::ptr::eq(*o, input))
        .filter(|o| o.name.rsplit_once('.').map_or("", |(_, e)| e) == ext)
        .count()
        + 1;
    if ext.is_empty() {
        format!("File{n}")
    } else {
        format!("File{n}.{ext}")
    }
}

fn write_container(
    path: &Path,
    metadata: &[u8],
    streams: &[(String, Vec<u8>)],
    template: Option<&Template>,
    seal_stream: Option<&[u8]>,
) -> Result<()> {
    let mut comp = cfb::create(path)?;

    {
        let mut s = comp.create_stream(crate::cfb::METADATA_STREAM)?;
        s.write_all(metadata)?;
    }
    for (name, data) in streams {
        let mut s = comp.create_stream(name)?;
        s.write_all(data)?;
    }

    // The auxiliary property set lives in its own storage, whose name differs
    // from the metadata stream's by three characters.
    if let Some(t) = template {
        comp.create_storage_all(&t.aux_storage)?;
        {
            let mut s = comp.create_stream(format!("{}/CONTENTS", t.aux_storage))?;
            s.write_all(&t.contents)?;
        }
        let mut s = comp.create_stream(format!("{}/prop0005", t.aux_storage))?;
        s.write_all(&t.prop0005)?;
    }

    if let Some(data) = seal_stream {
        let mut s = comp.create_stream(SEAL_STREAM)?;
        s.write_all(data)?;
    }

    comp.flush()?;
    Ok(())
}

/// Refuses a name `extract` would refuse: stored, the file could be listed
/// and removed but never written back to disk.
pub(crate) fn check_input_names(inputs: &[Input]) -> Result<()> {
    for input in inputs {
        if let Some(reason) = crate::extract::name_defect(&input.name) {
            return Err(Error::UnusableName {
                name: input.name.clone(),
                reason: reason.to_string(),
            });
        }
    }
    Ok(())
}

/// A login is shown in clear by every reader and typed by its owner: empty,
/// or with control characters, it can be neither.
pub(crate) fn check_login(login: &str) -> Result<()> {
    if login.is_empty() {
        return Err(Error::BadLogin(login.to_string(), "it is empty"));
    }
    if login.chars().any(char::is_control) {
        return Err(Error::BadLogin(
            login.to_string(),
            "it contains a control character",
        ));
    }
    Ok(())
}
