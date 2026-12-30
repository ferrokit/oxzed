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
//! The seal stream is always written: without it the client reports an
//! alteration.
//!
//! The archive is written beside its destination and renamed into place once
//! it is complete, so an interrupted creation leaves no half-written file
//! under the requested name.
//!
//! ```
//! use oxzed::create::{create, Input};
//!
//! # fn main() -> oxzed::Result<()> {
//! # let dir = std::env::temp_dir().join(format!("oxzed-doc-create-{}", std::process::id()));
//! # std::fs::create_dir_all(&dir)?;
//! # let path = dir.join("secret.zed");
//! let files = [Input::new("notes.txt", b"hello".to_vec())];
//! create(&path, "alice", "the password", &files)?;
//! # std::fs::remove_dir_all(&dir)?;
//! # Ok(())
//! # }
//! ```
//!
//! A [`Template`] read from a reference archive adds the auxiliary property
//! set, which makes the third seal pair computable: six digests rather than
//! four. The client does not require it, tested both ways.
//!
//! Not covered: access by RSA certificate is not implemented, and no AES-256
//! archive produced by an official client was available for comparison, though
//! the client opens and extracts ours. All of it rests on two versions of the
//! free client, ZED! FREE 2025.1.14 and 2026.3.6.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

use zeroize::Zeroizing;

use crate::atomic::Existing;
use crate::crypto::kdf;
use crate::crypto::{self, Derivation, EncryptionMode};
use crate::error::{Error, Result};
use crate::meta::{
    T_ACCESSLIST, T_ARCHIVE_CREATEDWITH, T_ARCHIVE_CREATIONTIME, T_ARCHIVE_EXTRAPROPS,
    T_ARCHIVE_PATHNAME, T_ENCRYPTION_MODE, T_ENCRYPTION_STRENGTH, T_FILENAME_CIPHERTEXT,
    T_FILENAME_HALFANON, T_FILEPROPS, T_FILES_IV, T_FILES_KEY_CIPHERTEXT, T_FILE_ID,
    T_FILE_LASTWRITETIME, T_FILE_SIZE, T_LOGIN, T_PARENT_DIRECTORY_ID, T_PASSWORDUSER,
    T_PBA_CHECKSUM, T_PBA_ITER, T_PBA_SALT, T_PBE_ITER, T_PBE_SALT, T_PKCS12_HASHFUNC, T_PRIV1,
    T_PRIV2, T_USER_CREATIONTIME,
};
use crate::seals::{T_BLOCK_1C, T_WRAPPED_KEY, T_WRAP_IV};
use crate::tlv::{field, Tag};

/// Archive key size.
///
/// ZED! FREE only emits AES-128, but can read AES-256. The size is not a
/// setting of its user interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeySize {
    /// 128 bits: what the free edition of the client writes.
    Aes128,
    /// 256 bits: what the free edition reads but does not write.
    Aes256,
}

impl KeySize {
    /// Size in bytes, as written in `encryption_strength`.
    #[must_use]
    pub fn bytes(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 => 32,
        }
    }
}

// Parameters taken from what ZED! FREE 2025.1 produces. The iteration counts
// are those observed on `tests/fixtures/test1.zed`, and ZED! FREE 2026.3.6
// writes the same ones.

/// Iterations of the derivation that yields the key wrapping the archive key.
const PBE_ITER: u32 = 100_000;
/// Iterations of the derivation that yields the password verifier.
const PBA_ITER: u32 = 200_000;
/// How names and contents are encrypted.
const MODE: EncryptionMode = EncryptionMode::CbcCts;
/// The code of [`MODE`], as `encryption_mode` stores it.
const MODE_CODE: u32 = 104;

/// A file to put in the archive.
#[derive(Clone)]
pub struct Input {
    /// The name the file is stored under, a single path component: no
    /// separator, no `..`, no control character.
    pub name: String,
    /// The content.
    pub data: Vec<u8>,
    /// When the file was last modified, as a Unix timestamp: recorded as
    /// its last-write date, as the client does. `None` records the moment
    /// it is added.
    pub modified: Option<i64>,
}

impl std::fmt::Debug for Input {
    // The content is what the archive is there to protect: its size only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Input")
            .field("name", &self.name)
            .field("len", &self.data.len())
            .field("modified", &self.modified)
            .finish()
    }
}

impl Input {
    /// A file dated at the moment it is added.
    #[must_use]
    pub fn new(name: impl Into<String>, data: Vec<u8>) -> Self {
        Input {
            name: name.into(),
            data,
            modified: None,
        }
    }

    /// Records `unix` as the file's last-write date, a Unix timestamp.
    #[must_use]
    pub fn modified(mut self, unix: i64) -> Self {
        self.modified = Some(unix);
        self
    }
}

/// Fills a buffer with random bytes.
///
/// The system source can theoretically fail; the error is propagated rather
/// than producing an archive with predictable keys.
fn fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Rng(e.to_string()))
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Windows FILETIME from a Unix timestamp.
fn filetime(unix: i64) -> [u8; 8] {
    const EPOCH_DELTA: i64 = 11_644_473_600;
    // A date before 1601 has no FILETIME: it is recorded as that origin.
    ((unix.saturating_add(EPOCH_DELTA).max(0) as u64).saturating_mul(10_000_000)).to_le_bytes()
}

pub(crate) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Builds a `passworduser` entry wrapping `archive_key`.
///
/// Public for programs that rebuild an access list by hand, such as the
/// `research/rebuild.rs` diagnostic tool; [`create`] and
/// [`add_password_access`](crate::edit::add_password_access) are what an
/// application calls.
///
/// Two fields follow the derivation, as observed on what each client writes:
///
/// | | `80750200` | `80780200` |
/// |---|---|---|
/// | ZED! FREE 2025.1.14, PKCS#12 SHA-256 | 12 | 22 |
/// | ZED! FREE 2026.3.6, PBKDF2 HMAC-SHA-512 | 43 | 43 |
///
/// `admin` says whether the access administers the archive. The access an
/// archive is created with carries `priv1` = 1 and `00830200` = 2; a user the
/// client adds afterwards carries neither field, as observed on an archive
/// ZED! FREE 2026.3.6 gave a second password access.
///
/// # Errors
///
/// [`Error::UnsupportedValue`] for PKCS#12 SHA-1, a derivation the format can
/// express and oxzed can read, but that no client was seen writing; and
/// [`Error::Rng`] when the system has no random source.
pub fn build_password_access(
    derivation: Derivation,
    login: &str,
    password: &str,
    archive_key: &[u8],
    created_at: i64,
    admin: bool,
) -> Result<Vec<u8>> {
    let (field_75, hashfunc_code): (u32, u32) = match derivation {
        Derivation::Pkcs12Sha256 => (12, 22),
        Derivation::Pbkdf2Sha512 => (43, 43),
        Derivation::Pkcs12Sha1 => {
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

    // Wrapped keys are the only elements padded, with PKCS#7: this one and
    // the secondary key of the `801c0600` block.
    let padded = crate::extract::pad_pkcs7(archive_key);
    let files_key_ciphertext = crypto::block::cbc_encrypt(&user_key, &user_iv, &padded)?;

    let mut access = Vec::new();
    access.extend(field(T_LOGIN, &utf16(login)));
    // login_md5: MD5 of the login encoded in UTF-16LE, without a trailing NUL.
    // A documented field that the spec presents as a mere index; it is in fact
    // **required**: without it, the official client rejects the archive
    // before even asking for the password.
    {
        use md5::Digest;
        access.extend(field(
            Tag::new([0x80, 0x72, 0x03, 0x00]),
            &md5::Md5::digest(utf16(login)),
        ));
    }
    if admin {
        access.extend(field(T_PRIV1, &[1])); // priv1: admin
        access.extend(field(T_PRIV2, &2u32.to_be_bytes()));
    }
    access.extend(field(T_FILES_KEY_CIPHERTEXT, &files_key_ciphertext));
    access.extend(field(
        Tag::new([0x80, 0x75, 0x02, 0x00]),
        &field_75.to_be_bytes(),
    ));
    access.extend(field(T_PBE_SALT, &pbe_salt));
    access.extend(field(T_PBE_ITER, &PBE_ITER.to_be_bytes()));
    access.extend(field(T_PKCS12_HASHFUNC, &hashfunc_code.to_be_bytes()));
    access.extend(field(T_PBA_CHECKSUM, &pba_checksum));
    access.extend(field(T_PBA_SALT, &pba_salt));
    access.extend(field(T_PBA_ITER, &PBA_ITER.to_be_bytes()));
    access.extend(field(
        Tag::new([0x80, 0x7c, 0x02, 0x00]),
        &102u32.to_be_bytes(),
    ));
    access.extend(field(T_USER_CREATIONTIME, &filetime(created_at)));

    Ok(field(T_PASSWORDUSER, &access))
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
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Template {
    /// Path of the auxiliary storage, e.g. `\u{5}Rydaaaqa...`.
    pub aux_storage: String,
    /// Its `CONTENTS` stream.
    pub contents: Vec<u8>,
    /// Its `prop0005` stream, the object the third seal pair covers.
    pub prop0005: Vec<u8>,
}

impl Template {
    /// Reads the auxiliary property set of a reference archive. Needs no
    /// password: none of this is encrypted with the archive key.
    ///
    /// # Errors
    ///
    /// [`Error::MissingStream`] when the archive has no auxiliary property
    /// set, which is the case of every archive oxzed wrote without one.
    pub fn read(path: impl AsRef<Path>) -> Result<Self> {
        let mut container = crate::cfb::Container::open(path.as_ref())?;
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

        Ok(Template {
            aux_storage,
            contents,
            prop0005,
        })
    }
}

/// Name of the seal stream, at the container's root.
pub const SEAL_STREAM: &str = "~zedCFSTG_PGI_SEAL_STREAM";

/// How an archive is created: who opens it, and with which parameters.
///
/// ```
/// use oxzed::create::{KeySize, Options};
/// use oxzed::crypto::Derivation;
///
/// let options = Options::new("alice")
///     .key_size(KeySize::Aes256)
///     .derivation(Derivation::Pbkdf2Sha512);
/// ```
#[derive(Debug, Clone)]
pub struct Options {
    login: String,
    key_size: KeySize,
    derivation: Derivation,
    template: Option<Template>,
    overwrite: bool,
    unchecked_names: bool,
    created_with: Option<String>,
}

impl Options {
    /// Options for an archive opened with `login`: AES-128 and the PKCS#12
    /// SHA-256 derivation, what both client versions read.
    #[must_use]
    pub fn new(login: impl Into<String>) -> Self {
        Options {
            login: login.into(),
            key_size: KeySize::Aes128,
            derivation: Derivation::Pkcs12Sha256,
            template: None,
            overwrite: true,
            unchecked_names: false,
            created_with: None,
        }
    }

    /// The size of the archive key.
    ///
    /// **AES-256 is not validated against an archive produced by an official
    /// client**: the free edition writes 128 bits only. It is checked by
    /// round trip, and by reading back in the official client, which reads
    /// what it cannot write.
    #[must_use]
    pub fn key_size(mut self, key_size: KeySize) -> Self {
        self.key_size = key_size;
        self
    }

    /// The password derivation of the access entry.
    ///
    /// [`Derivation::Pkcs12Sha256`] by default, what ZED! FREE 2025.1.14 writes and
    /// what 2026.3.6 still reads. [`Derivation::Pbkdf2Sha512`] is what 2026.3.6
    /// writes itself; an older client is not expected to read it.
    #[must_use]
    pub fn derivation(mut self, derivation: Derivation) -> Self {
        self.derivation = derivation;
        self
    }

    /// Copies the auxiliary property set of a reference archive, which makes
    /// the third seal pair computable. The client does not require it.
    #[must_use]
    pub fn template(mut self, template: Template) -> Self {
        self.template = Some(template);
        self
    }

    /// Whether a file already at the destination is replaced, which is the
    /// default, as for [`std::fs::write`]. With `false`, creation fails with
    /// [`Error::AlreadyExists`] instead, including when the file appears
    /// while the archive is being written.
    #[must_use]
    pub fn overwrite(mut self, overwrite: bool) -> Self {
        self.overwrite = overwrite;
        self
    }

    /// The text of `archive_createdwith`, the field that names the
    /// application an archive comes from.
    ///
    /// By default the field is not written, which the format allows: oxzed is
    /// none of the products the official client knows, and that client then
    /// shows "Not available" for the creator. A text it does not recognise
    /// makes its Properties window leave the creator, the creation date and
    /// the encryption blank; the archive opens all the same.
    /// [`application_name`](crate::meta::application_name) tells how the
    /// client reads an identifier.
    #[must_use]
    pub fn created_with(mut self, identifier: impl Into<String>) -> Self {
        self.created_with = Some(identifier.into());
        self
    }

    /// Stores names [`safe_filename`](crate::extract::safe_filename) refuses,
    /// such as `../x`. Nothing in the command line turns it on: it exists to
    /// build the hostile archives the extraction tests need.
    #[doc(hidden)]
    #[must_use]
    pub fn unchecked_names(mut self) -> Self {
        self.unchecked_names = true;
        self
    }
}

/// Creates a password-protected archive with the default [`Options`].
///
/// # Errors
///
/// Those of [`create_with`].
pub fn create(path: impl AsRef<Path>, login: &str, password: &str, inputs: &[Input]) -> Result<()> {
    create_with(path, password, inputs, &Options::new(login))
}

/// Creates a password-protected archive.
///
/// Every input lands at the archive's root, so two inputs with the same name
/// are refused: the archive would hold two entries no file system can restore
/// side by side, and extracting it would silently keep only one.
///
/// The file is written beside `path` and renamed into place once complete:
/// nothing is left there by a creation that fails. A file already at `path`
/// is replaced, keeping its permissions, unless [`Options::overwrite`] says
/// otherwise; a symbolic link is followed.
///
/// # Errors
///
/// [`Error::BadLogin`], [`Error::UnusableName`] and [`Error::DuplicateName`]
/// before anything is written; [`Error::UnsupportedValue`] for a derivation
/// oxzed does not write; [`Error::AlreadyExists`] and [`Error::ReadOnly`] for
/// a destination that is not to be replaced; [`Error::Io`] when the file
/// cannot be written.
pub fn create_with(
    path: impl AsRef<Path>,
    password: &str,
    inputs: &[Input],
    opts: &Options,
) -> Result<()> {
    let path = path.as_ref();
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
        build_password_access(opts.derivation, login, password, &archive_key, now, true)?;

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
    props.extend(field(Tag::new([0x00, 0x22, 0x03, 0x00]), &archive_guid));
    props.extend(field(T_ARCHIVE_PATHNAME, &utf16("(none)")));
    props.extend(field(Tag::new([0x80, 0x25, 0x03, 0x00]), &unknown_0825));
    props.extend(field(T_ENCRYPTION_MODE, &MODE_CODE.to_be_bytes()));
    props.extend(field(
        T_ENCRYPTION_STRENGTH,
        &(strength as u32).to_be_bytes(),
    ));
    props.extend(field(T_FILES_IV, &files_iv));
    props.extend(field(
        Tag::new([0x80, 0x29, 0x02, 0x00]),
        &6u32.to_be_bytes(),
    ));

    let mut extra = Vec::new();
    // Optional in the specification, and left out unless the caller names
    // an application: oxzed is not one of the publisher's products.
    if let Some(identifier) = &opts.created_with {
        extra.extend(field(T_ARCHIVE_CREATEDWITH, &utf16(identifier)));
    }
    extra.extend(field(T_ARCHIVE_CREATIONTIME, &filetime(now)));
    // Two constants, not checksums: two archives created independently by the
    // oracle carry exactly the same values.
    extra.extend(field(
        Tag::new([0x00, 0xc8, 0x02, 0x00]),
        &0xd687_e9dcu32.to_be_bytes(),
    ));
    extra.extend(field(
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

    let padded_seal = crate::extract::pad_pkcs7(&seal_key);
    let wrapped = crypto::block::cbc_encrypt(&archive_key, &seal_iv, &padded_seal)?;

    let mut block1c = Vec::new();
    block1c.extend(field(T_WRAPPED_KEY, &wrapped));
    block1c.extend(field(
        Tag::new([0x00, 0xe1, 0x02, 0x00]),
        &102u32.to_be_bytes(),
    ));
    block1c.extend(field(T_WRAP_IV, &seal_iv));
    block1c.extend(field(Tag::new([0x00, 0xe3, 0x03, 0x00]), &seal_id));
    block1c.extend(field(
        Tag::new([0x00, 0xe4, 0x02, 0x00]),
        &(strength as u32).to_be_bytes(),
    ));

    // Block 001d0600: three constants, not counters: two oracle archives, one
    // with three files and the other with a single one, carry the same values
    // 3, 3 and 52.
    let mut block1d = Vec::new();
    block1d.extend(field(
        Tag::new([0x00, 0xf0, 0x02, 0x00]),
        &3u32.to_be_bytes(),
    ));
    block1d.extend(field(
        Tag::new([0x00, 0xf1, 0x02, 0x00]),
        &3u32.to_be_bytes(),
    ));
    block1d.extend(field(
        Tag::new([0x00, 0xf2, 0x02, 0x00]),
        &52u32.to_be_bytes(),
    ));

    let mut ctlfile = Vec::new();
    ctlfile.extend(field(
        Tag::new([0x80, 0x10, 0x02, 0x00]),
        &2u32.to_be_bytes(),
    ));
    ctlfile.extend(field(T_FILEPROPS, &props));
    ctlfile.extend(field(T_ACCESSLIST, &accesslist));
    ctlfile.extend(field(T_ARCHIVE_EXTRAPROPS, &extra));
    ctlfile.extend(field(T_BLOCK_1C, &block1c));
    ctlfile.extend(field(Tag::new([0x00, 0x1d, 0x06, 0x00]), &block1d));

    // --- catalog and content streams -------------------------------------
    // `_catalog` header, absent from the 2017 spec, which only describes a
    // sequence of `fileprops`. The five fields are constant: two oracle
    // archives, one with three files and the other with a single one, carry
    // exactly the same values, including 00140200 = 3, which is therefore not
    // an entry counter. Without this header, the client accepts the password
    // and then fails reading the catalog ("Data encoding error (code 5)").
    let mut catalog = Vec::new();
    catalog.extend(field(
        Tag::new([0x80, 0x10, 0x02, 0x00]),
        &2u32.to_be_bytes(),
    ));
    catalog.extend(field(Tag::new([0x00, 0x12, 0x01, 0x00]), &[1]));
    catalog.extend(field(Tag::new([0x00, 0x13, 0x01, 0x00]), &[0]));
    catalog.extend(field(
        Tag::new([0x00, 0x14, 0x02, 0x00]),
        &3u32.to_be_bytes(),
    ));
    catalog.extend(field(Tag::new([0x00, 0x15, 0x01, 0x00]), &[1]));

    let mut streams: Vec<(String, Vec<u8>)> = Vec::new();
    let mut halfanons = Halfanon::default();

    for input in inputs {
        let file = new_file(
            MODE,
            &archive_key,
            &seal_key,
            &files_iv,
            &input.name,
            &halfanons.next(&input.name),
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
    let seal_stream = crate::seals::build_stream(&[0u8; 32], filetime(now));

    let existing = if opts.overwrite {
        Existing::Replace
    } else {
        Existing::Refuse
    };
    crate::atomic::write(path, existing, |tmp| {
        write_container(
            tmp,
            &metadata,
            &streams,
            opts.template.as_ref(),
            &seal_stream,
        )?;
        crate::seals::finalize_container(tmp, &seal_key)
    })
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

    let iv = crate::extract::xor_iv(files_iv, &file_id);

    let name_ct = mode.encrypt(archive_key, &iv, &utf16(name))?;

    let mut e = Vec::new();
    e.extend(field(T_FILE_ID, &file_id));
    e.extend(field(T_PARENT_DIRECTORY_ID, &[0u8; 16]));
    e.extend(field(T_FILENAME_HALFANON, &utf16(halfanon)));
    e.extend(field(T_FILE_SIZE, &(data.len() as u64).to_le_bytes()));
    e.extend(field(Tag::new([0x80, 0x34, 0x05, 0x00]), &filetime(now)));
    e.extend(field(
        T_FILE_LASTWRITETIME,
        &filetime(modified.unwrap_or(now)),
    ));
    e.extend(field(Tag::new([0x80, 0x36, 0x05, 0x00]), &filetime(now)));
    e.extend(field(T_FILENAME_CIPHERTEXT, &name_ct));
    e.extend(field(Tag::new([0x00, 0x39, 0x05, 0x00]), &[0]));

    // zlib, then encryption in 512-byte chunks.
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data)?;
    let compressed = enc.finish()?;

    let stream = mode.encrypt_chunks(archive_key, &iv, &compressed)?;

    // The entry's two seals: one over the content, one over the stream as
    // stored. The client checks the second before extracting a file, and
    // refuses with "corrupted encrypted container" when it does not match.
    e.extend(field(
        crate::seals::T_CONTENT_SEAL,
        &crate::seals::file_seal(seal_key, &file_id, data),
    ));
    e.extend(field(
        crate::seals::T_STREAM_SEAL,
        &crate::seals::file_seal(seal_key, &file_id, &stream),
    ));

    Ok(NewFile {
        entry: field(T_FILEPROPS, &e),
        stream_name: crate::meta::stream_name(&file_id),
        stream,
    })
}

/// Hands out half-anonymized names: `File<n>.<ext>`, numbered per extension,
/// as the official client does.
#[derive(Default)]
pub(crate) struct Halfanon {
    /// The highest number used so far, by extension.
    highest: HashMap<String, u64>,
}

impl Halfanon {
    /// Takes note of a name the catalog already uses.
    pub(crate) fn seen(&mut self, taken: &str) {
        let ext = extension(taken);
        // Without an extension the whole name is the stem, a trailing dot
        // included.
        let stem = match taken.rsplit_once('.') {
            Some((stem, _)) if !ext.is_empty() => stem,
            _ => taken,
        };
        if let Some(n) = stem
            .strip_prefix("File")
            .and_then(|n| n.parse::<u64>().ok())
        {
            let highest = self.highest.entry(ext.to_string()).or_insert(0);
            *highest = (*highest).max(n);
        }
    }

    /// The next free name for the extension of `name`: `n` is one above the
    /// highest in use, so that a name freed by a removal is not handed out
    /// twice.
    pub(crate) fn next(&mut self, name: &str) -> String {
        let ext = extension(name);
        let highest = self.highest.entry(ext.to_string()).or_insert(0);
        *highest = highest.saturating_add(1);
        let n = *highest;
        if ext.is_empty() {
            format!("File{n}")
        } else {
            format!("File{n}.{ext}")
        }
    }
}

fn extension(name: &str) -> &str {
    name.rsplit_once('.').map_or("", |(_, e)| e)
}

fn write_container(
    path: &Path,
    metadata: &[u8],
    streams: &[(String, Vec<u8>)],
    template: Option<&Template>,
    seal_stream: &[u8],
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

    comp.create_stream(SEAL_STREAM)?.write_all(seal_stream)?;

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
