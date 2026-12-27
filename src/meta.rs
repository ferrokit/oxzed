//! Archive metadata model and parsing of the `_ctlfile` / `_catalog` TLV.

use std::collections::HashSet;

use crate::crypto::{self, EncryptionMode, HashFunc};
use crate::error::{Error, Result};
use crate::tlv::{as_u32, as_u64_le, as_utf16, filetime_to_unix, Tag, Tlv};

// --- TLV types, taken as is from references/zed.md ------------------------

pub(crate) const T_FILEPROPS: Tag = Tag::new([0x80, 0x11, 0x06, 0x00]);
pub(crate) const T_ARCHIVE_EXTRAPROPS: Tag = Tag::new([0x00, 0x1b, 0x06, 0x00]);
pub(crate) const T_ACCESSLIST: Tag = Tag::new([0x80, 0x14, 0x06, 0x00]);

const T_ARCHIVE_PATHNAME: Tag = Tag::new([0x00, 0x23, 0x04, 0x00]);
const T_ENCRYPTION_MODE: Tag = Tag::new([0x80, 0x27, 0x02, 0x00]);
const T_ENCRYPTION_STRENGTH: Tag = Tag::new([0x80, 0x26, 0x02, 0x00]);
const T_FILES_IV: Tag = Tag::new([0x80, 0x28, 0x05, 0x00]);

const T_ARCHIVE_CREATIONTIME: Tag = Tag::new([0x00, 0xc4, 0x05, 0x00]);
const T_ARCHIVE_CREATEDWITH: Tag = Tag::new([0x00, 0xc0, 0x04, 0x00]);

pub(crate) const T_PASSWORDUSER: Tag = Tag::new([0x80, 0x61, 0x06, 0x00]);
pub(crate) const T_RSAUSER: Tag = Tag::new([0x80, 0x62, 0x06, 0x00]);
pub(crate) const T_LOGIN: Tag = Tag::new([0x80, 0x71, 0x04, 0x00]);
const T_PRIV1: Tag = Tag::new([0x80, 0x7e, 0x01, 0x00]);
const T_PRIV2: Tag = Tag::new([0x00, 0x83, 0x02, 0x00]);
const T_USER_CREATIONTIME: Tag = Tag::new([0x00, 0x84, 0x05, 0x00]);
const T_PBE_SALT: Tag = Tag::new([0x80, 0x76, 0x05, 0x00]);
const T_PBE_ITER: Tag = Tag::new([0x80, 0x77, 0x02, 0x00]);
const T_PKCS12_HASHFUNC: Tag = Tag::new([0x80, 0x78, 0x02, 0x00]);
const T_PBA_SALT: Tag = Tag::new([0x80, 0x7a, 0x05, 0x00]);
const T_PBA_ITER: Tag = Tag::new([0x80, 0x7b, 0x02, 0x00]);
const T_PBA_CHECKSUM: Tag = Tag::new([0x80, 0x79, 0x05, 0x00]);
const T_FILES_KEY_CIPHERTEXT: Tag = Tag::new([0x80, 0x74, 0x05, 0x00]);
const T_CERTIFICATE: Tag = Tag::new([0x80, 0x7d, 0x05, 0x00]);

const T_FILE_ID: Tag = Tag::new([0x80, 0x30, 0x05, 0x00]);
const T_FILENAME_HALFANON: Tag = Tag::new([0x80, 0x31, 0x04, 0x00]);
const T_FILENAME_CIPHERTEXT: Tag = Tag::new([0x00, 0x38, 0x05, 0x00]);
const T_FILE_SIZE: Tag = Tag::new([0x80, 0x33, 0x05, 0x00]);
const T_FILE_LASTWRITETIME: Tag = Tag::new([0x80, 0x35, 0x05, 0x00]);
const T_PARENT_DIRECTORY_ID: Tag = Tag::new([0x00, 0x37, 0x05, 0x00]);
const T_IS_DIR: Tag = Tag::new([0x80, 0x32, 0x01, 0x00]);

// --- Model -----------------------------------------------------------------

/// Global archive properties.
#[derive(Debug)]
pub struct GlobalProps {
    pub archive_pathname: Option<String>,
    pub mode_code: u32,
    pub mode: Option<EncryptionMode>,
    /// AES key size **in bytes**, as stored.
    pub strength_bytes: u32,
    pub files_iv: Vec<u8>,
}

/// Additional properties, all optional.
#[derive(Debug, Default)]
pub struct ExtraProps {
    pub created_with: Option<String>,
    pub creation_time: Option<i64>,
}

/// Method giving access to the archive key.
#[derive(Debug)]
pub enum AccessKind {
    Password {
        pbe_iter: Option<u32>,
        pba_iter: Option<u32>,
        hashfunc_code: Option<u32>,
        hashfunc: Option<HashFunc>,
        pbe_salt: Vec<u8>,
        pba_salt: Vec<u8>,
        /// Password verifier (PBA derivation, 8 bytes).
        pba_checksum: Vec<u8>,
    },
    Rsa {
        certificate: Vec<u8>,
    },
}

#[derive(Debug)]
pub struct Access {
    pub login: String,
    pub kind: AccessKind,
    pub is_admin: bool,
    pub is_mandatory: bool,
    pub creation_time: Option<i64>,
    /// The archive key, itself encrypted with the key derived from the secret.
    pub files_key_ciphertext: Vec<u8>,
}

/// A catalog entry: file or directory.
#[derive(Debug)]
pub struct Entry {
    pub file_id: Vec<u8>,
    pub parent_id: Vec<u8>,
    /// Half-anonymized name, stored **in clear** in the archive (e.g.
    /// `File1.txt`). The real name is encrypted with the archive key and
    /// requires the password.
    pub halfanon: Option<String>,
    pub filename_ciphertext: Vec<u8>,
    pub size: Option<u64>,
    pub last_write: Option<i64>,
    pub is_dir: bool,
    /// Seal of the content (`00400500`), when the entry carries one. See
    /// [`crate::seals::file_seal`].
    pub content_seal: Option<Vec<u8>>,
    /// Seal of the stream as stored (`00410500`), when the entry carries one.
    pub stream_seal: Option<Vec<u8>>,
}

impl Entry {
    /// Name of the MS-CFB stream holding the content.
    ///
    /// The identifier's first fifteen bytes, shuffled as the specification
    /// describes, then encoded in hexadecimal: thirty characters, one under
    /// the 31-character limit of MS-CFB directory entries. The sixteenth
    /// byte, zero in every archive seen, takes no part.
    ///
    /// The official client always keeps the fifteen bytes. `zedie.py` strips
    /// every trailing zero byte instead, which gives the same name unless the
    /// fifteenth byte is zero too; ZED! FREE 2026.3.6 does not find a stream
    /// named that shorter way and hides the file. See
    /// [`Entry::legacy_stream_name`].
    pub fn stream_name(&self) -> Option<String> {
        self.shuffled_id()
            .map(|id| hex::encode_upper(&id[..STREAM_NAME_BYTES]))
    }

    /// The name `zedie.py`, and early versions of oxzed, derive: every trailing
    /// zero byte stripped. `None` when it is the same as
    /// [`Entry::stream_name`], which is the case for 255 identifiers in 256.
    /// Only read as a fallback, never written.
    pub fn legacy_stream_name(&self) -> Option<String> {
        let id = self.shuffled_id()?;
        let end = id.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
        (end != STREAM_NAME_BYTES).then(|| hex::encode_upper(&id[..end]))
    }

    fn shuffled_id(&self) -> Option<[u8; 16]> {
        const ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
        let id: &[u8; 16] = self.file_id.as_slice().try_into().ok()?;
        Some(ORDER.map(|i| id[i]))
    }
}

/// Bytes of a file identifier that name its stream.
const STREAM_NAME_BYTES: usize = 15;

/// All the metadata readable without a password.
#[derive(Debug)]
pub struct Metadata {
    pub global: GlobalProps,
    pub extra: ExtraProps,
    pub access: Vec<Access>,
    pub entries: Vec<Entry>,
    /// Names of the OLEPS properties present, to report unknown additions.
    pub property_names: Vec<String>,
}

// --- Parsing ---------------------------------------------------------------

/// Removes the obfuscation layer of the `_ctlfile`.
///
/// Layout (spec, `_ctlfile` section):
/// delimiter(16) + version(2) + IV(16) + ciphertext + total length (uint32be)
/// + delimiter(16) + `"ZoneCentral (R)"` + NUL.
///
/// The version is `0100` in the 2017 spec and `0200` in 2025 archives.
pub fn deobfuscate_ctlfile(blob: &[u8]) -> Result<Vec<u8>> {
    const INTRO: usize = 18;
    const OUTRO: usize = 32;

    if blob.len() < INTRO + 16 + 4 + OUTRO {
        return Err(Error::MalformedCtlfile(format!(
            "{} bytes, too short for the header",
            blob.len()
        )));
    }
    if blob[..16] != crypto::CTLFILE_DELIMITER {
        return Err(Error::MalformedCtlfile(
            "static delimiter missing at the start".into(),
        ));
    }

    let version = [blob[16], blob[17]];
    if version != crypto::CTLFILE_VERSION && version != crypto::CTLFILE_VERSION_LEGACY {
        return Err(Error::MalformedCtlfile(format!(
            "unknown _ctlfile version: {:02x}{:02x}",
            version[0], version[1]
        )));
    }

    let declared = u32::from_be_bytes([
        blob[blob.len() - OUTRO - 4],
        blob[blob.len() - OUTRO - 3],
        blob[blob.len() - OUTRO - 2],
        blob[blob.len() - OUTRO - 1],
    ]) as usize;

    if declared < INTRO + 16 || declared > blob.len() {
        return Err(Error::MalformedCtlfile(format!(
            "declared length {declared} inconsistent with a {}-byte blob",
            blob.len()
        )));
    }

    let mut iv = [0u8; 16];
    iv.copy_from_slice(&blob[INTRO..INTRO + 16]);
    let ciphertext = &blob[INTRO + 16..declared];

    crypto::stream::decrypt(&crypto::CTLFILE_STATIC_KEY, &iv, ciphertext)
}

impl Metadata {
    /// Returns the entries in an order where **every parent precedes its
    /// children**, and directories come before files at the same level.
    ///
    /// Simply sorting "directories first" is not enough: among themselves,
    /// catalog order is arbitrary, and a subdirectory may precede its parent.
    /// A topological sort is therefore required.
    ///
    /// The errors returned separate two malformed archives that are not handled
    /// the same way: a missing parent (orphan entry) and a cycle in the
    /// hierarchy.
    ///
    /// Identifiers are checked first. Two entries sharing one, or a directory
    /// carrying the root's (empty or all zeros), would make "the children of
    /// this directory" ambiguous: such a directory can be its own child, which
    /// no ordering detects and which sends a recursive walk into a loop.
    pub fn hierarchy_order(&self) -> Result<Vec<&Entry>> {
        let is_root = |id: &[u8]| id.is_empty() || id.iter().all(|&b| b == 0);

        let mut seen: HashSet<&[u8]> = HashSet::with_capacity(self.entries.len());
        for e in &self.entries {
            if e.is_dir && is_root(&e.file_id) {
                return Err(Error::InvalidEntryId(format!(
                    "a directory carries the root identifier ({:?})",
                    hex::encode(&e.file_id)
                )));
            }
            if !seen.insert(e.file_id.as_slice()) {
                return Err(Error::InvalidEntryId(format!(
                    "{:?} is used by several entries",
                    hex::encode(&e.file_id)
                )));
            }
        }

        let mut remaining: Vec<&Entry> = self.entries.iter().collect();
        // Directories first on each pass: a file cannot be anybody's parent,
        // so placing it early never helps.
        remaining.sort_by_key(|e| !e.is_dir);

        let mut known: HashSet<&[u8]> = HashSet::new();
        let mut order: Vec<&Entry> = Vec::with_capacity(remaining.len());

        while !remaining.is_empty() {
            let before = remaining.len();
            remaining.retain(|e| {
                let ready = is_root(&e.parent_id) || known.contains(e.parent_id.as_slice());
                if ready {
                    if e.is_dir {
                        known.insert(&e.file_id);
                    }
                    order.push(e);
                }
                !ready
            });

            if remaining.len() == before {
                // No more progress: either a parent is missing, or the
                // remaining entries reference each other in a loop. Only a
                // directory can be a parent: an entry pointing at a file is an
                // orphan, not a cycle.
                let dirs: HashSet<&[u8]> = self
                    .entries
                    .iter()
                    .filter(|e| e.is_dir)
                    .map(|e| e.file_id.as_slice())
                    .collect();
                let orphan = remaining
                    .iter()
                    .find(|e| !dirs.contains(e.parent_id.as_slice()));
                return Err(match orphan {
                    Some(e) => Error::OrphanEntry(hex::encode(&e.parent_id)),
                    None => Error::HierarchyCycle,
                });
            }
        }

        Ok(order)
    }
}

/// Puts the static obfuscation layer back around a plaintext `_ctlfile`.
///
/// Exact inverse of [`deobfuscate_ctlfile`]. The IV is drawn at random, as the
/// official client does.
pub fn obfuscate_ctlfile(plain: &[u8]) -> Result<Vec<u8>> {
    let mut iv = [0u8; 16];
    getrandom::fill(&mut iv).map_err(|e| Error::Rng(e.to_string()))?;
    let ct = crypto::stream::encrypt(&crypto::CTLFILE_STATIC_KEY, &iv, plain)?;

    let mut out = Vec::with_capacity(66 + ct.len());
    out.extend_from_slice(&crypto::CTLFILE_DELIMITER);
    out.extend_from_slice(&crypto::CTLFILE_VERSION);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&((18 + 16 + ct.len()) as u32).to_be_bytes());
    out.extend_from_slice(&crypto::CTLFILE_DELIMITER);
    out.extend_from_slice(b"ZoneCentral (R)\0");
    Ok(out)
}

/// Parses the decrypted `_ctlfile` and the `_catalog`.
pub fn parse(ctlfile: &[u8], catalog: &[u8], property_names: Vec<String>) -> Result<Metadata> {
    let ctl = Tlv::parse(ctlfile)?;

    let props = ctl
        .get_sub(T_FILEPROPS)?
        .ok_or_else(|| Error::MalformedTlv("fileprops missing from the _ctlfile".into()))?;

    let mode_code = props
        .get(T_ENCRYPTION_MODE)
        .ok_or_else(|| Error::MalformedTlv("encryption_mode missing".into()))
        .and_then(|v| as_u32("encryption_mode", v))?;

    let strength_bytes = props
        .get(T_ENCRYPTION_STRENGTH)
        .ok_or_else(|| Error::MalformedTlv("encryption_strength missing".into()))
        .and_then(|v| as_u32("encryption_strength", v))?;

    let global = GlobalProps {
        archive_pathname: props.get(T_ARCHIVE_PATHNAME).map(as_utf16),
        mode_code,
        mode: EncryptionMode::from_code(mode_code),
        strength_bytes,
        files_iv: props.get(T_FILES_IV).unwrap_or_default().to_vec(),
    };

    let extra = match ctl.get_sub(T_ARCHIVE_EXTRAPROPS)? {
        Some(e) => ExtraProps {
            created_with: e.get(T_ARCHIVE_CREATEDWITH).map(as_utf16),
            creation_time: e.get(T_ARCHIVE_CREATIONTIME).and_then(filetime_to_unix),
        },
        None => ExtraProps::default(),
    };

    let mut access = Vec::new();
    if let Some(list) = ctl.get_sub(T_ACCESSLIST)? {
        for u in list.get_all_sub(T_PASSWORDUSER)? {
            access.push(parse_access(&u, true)?);
        }
        for u in list.get_all_sub(T_RSAUSER)? {
            access.push(parse_access(&u, false)?);
        }
    }

    let cat = Tlv::parse(catalog)?;
    let mut entries = Vec::new();
    for f in cat.get_all_sub(T_FILEPROPS)? {
        entries.push(Entry {
            file_id: f.get(T_FILE_ID).unwrap_or_default().to_vec(),
            parent_id: f.get(T_PARENT_DIRECTORY_ID).unwrap_or_default().to_vec(),
            halfanon: f.get(T_FILENAME_HALFANON).map(as_utf16),
            filename_ciphertext: f.get(T_FILENAME_CIPHERTEXT).unwrap_or_default().to_vec(),
            size: f
                .get(T_FILE_SIZE)
                .map(|v| as_u64_le("file_size", v))
                .transpose()?,
            last_write: f.get(T_FILE_LASTWRITETIME).and_then(filetime_to_unix),
            content_seal: f.get(crate::seals::T_CONTENT_SEAL).map(<[u8]>::to_vec),
            stream_seal: f.get(crate::seals::T_STREAM_SEAL).map(<[u8]>::to_vec),
            // `is_dir` is **one** byte, not four: the 2017 spec states uint32be,
            // but its type ends in `0100`, the uchar convention (like `priv1`,
            // which the same spec documents correctly). Observed on a 2025
            // archive containing a directory. Both sizes are accepted rather
            // than rejecting a variant.
            is_dir: match f.get(T_IS_DIR) {
                None => false,
                Some([n]) => *n == 1,
                Some(v) => as_u32("is_dir", v)? == 1,
            },
        });
    }

    Ok(Metadata {
        global,
        extra,
        access,
        entries,
        property_names,
    })
}

fn parse_access(u: &Tlv, by_password: bool) -> Result<Access> {
    let priv1 = u.get(T_PRIV1).and_then(|v| v.first().copied());
    let priv2 = u.get(T_PRIV2).map(|v| as_u32("priv2", v)).transpose()?;

    let kind = if by_password {
        let code = u
            .get(T_PKCS12_HASHFUNC)
            .map(|v| as_u32("pkcs12_hashfunc", v))
            .transpose()?;
        AccessKind::Password {
            pbe_iter: u
                .get(T_PBE_ITER)
                .map(|v| as_u32("pbe_iter", v))
                .transpose()?,
            pba_iter: u
                .get(T_PBA_ITER)
                .map(|v| as_u32("pba_iter", v))
                .transpose()?,
            hashfunc_code: code,
            hashfunc: code.and_then(HashFunc::from_code),
            pbe_salt: u.get(T_PBE_SALT).unwrap_or_default().to_vec(),
            pba_salt: u.get(T_PBA_SALT).unwrap_or_default().to_vec(),
            pba_checksum: u.get(T_PBA_CHECKSUM).unwrap_or_default().to_vec(),
        }
    } else {
        AccessKind::Rsa {
            certificate: u.get(T_CERTIFICATE).unwrap_or_default().to_vec(),
        }
    };

    Ok(Access {
        login: u.get(T_LOGIN).map(as_utf16).unwrap_or_default(),
        kind,
        is_admin: priv1 == Some(1) || priv2 == Some(2),
        is_mandatory: priv2 == Some(5),
        creation_time: u.get(T_USER_CREATIONTIME).and_then(filetime_to_unix),
        files_key_ciphertext: u.get(T_FILES_KEY_CIPHERTEXT).unwrap_or_default().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Vector from `zedie.py` (`test_file_id2stream_id`): the
    /// `file_id` ends with a zero byte, so the name is 30 characters long.
    #[test]
    fn stream_name_matches_the_reference_vector() {
        let e = Entry {
            file_id: hex::decode("F714C09327642647991FF50D4552FB00").unwrap(),
            parent_id: vec![],
            halfanon: None,
            filename_ciphertext: vec![],
            size: None,
            last_write: None,
            is_dir: false,
            content_seal: None,
            stream_seal: None,
        };
        assert_eq!(
            e.stream_name().as_deref(),
            Some("93C014F764274726991FF50D4552FB")
        );
    }

    fn entry_with_id(id: &str) -> Entry {
        Entry {
            file_id: hex::decode(id).unwrap(),
            parent_id: vec![],
            halfanon: None,
            filename_ciphertext: vec![],
            size: None,
            last_write: None,
            is_dir: false,
            content_seal: None,
            stream_seal: None,
        }
    }

    /// Observed on ZED! FREE 2026.3.6: with a zero fifteenth byte, the client
    /// finds the stream under the thirty-character name and not under the
    /// shorter one `zedie.py` derives.
    #[test]
    fn stream_name_keeps_a_zero_fifteenth_byte() {
        let e = entry_with_id("723e381bafcaf095a794aab4ecc70000");
        assert_eq!(
            e.stream_name().as_deref(),
            Some("1B383E72CAAF95F0A794AAB4ECC700")
        );
        assert_eq!(
            e.legacy_stream_name().as_deref(),
            Some("1B383E72CAAF95F0A794AAB4ECC7")
        );
        let usual = entry_with_id("F714C09327642647991FF50D4552FB00");
        assert_eq!(usual.legacy_stream_name(), None);
    }

    #[test]
    fn ctlfile_without_delimiter_rejected() {
        let blob = vec![0u8; 80];
        assert!(matches!(
            deobfuscate_ctlfile(&blob),
            Err(Error::MalformedCtlfile(_))
        ));
    }

    #[test]
    fn ctlfile_too_short_rejected() {
        assert!(deobfuscate_ctlfile(&[0u8; 10]).is_err());
    }
}
