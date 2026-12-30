//! The high-level reading API: open an archive, unlock it, read its files.
//!
//! [`Archive`] is what can be known without a secret, [`Unlocked`] what a
//! password gives access to. Everything here checks what it reads the way the
//! official client does: a file whose stored stream no longer matches its
//! seal is refused, names that would escape a destination directory are
//! rejected, and a file that is not the size the catalog declares is an
//! error.
//!
//! ```no_run
//! use oxzed::Archive;
//!
//! # fn main() -> oxzed::Result<()> {
//! let archive = Archive::open("secret.zed")?;
//! let mut unlocked = archive.unlock(Some("alice"), "the password")?;
//! for item in unlocked.items()? {
//!     if !item.is_dir() {
//!         let data = unlocked.read(&item)?;
//!         println!("{}: {} bytes", item.path().display(), data.len());
//!     }
//! }
//! # Ok(())
//! # }
//! ```

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::cfb::Container;
use crate::error::{Error, Result};
use crate::extract::{self, ArchiveKey};
use crate::meta::{Access, Entry, Metadata};
use crate::seals::{self, Defect, Verdict};

/// A `.zed` archive, opened without a secret.
///
/// Holds everything the format leaves readable to anyone: the encryption
/// parameters, the access entries and the catalog with its half-anonymized
/// names. Real names and contents need [`Archive::unlock`].
#[derive(Debug, Clone)]
pub struct Archive {
    path: PathBuf,
    meta: Metadata,
}

impl Archive {
    /// Opens an archive and reads its metadata. Needs no password.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read, is not an MS-CFB container, or
    /// does not carry the metadata of a `.zed` archive.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let meta = crate::read_metadata(&path)?;
        Ok(Archive { path, meta })
    }

    /// Where the archive was opened from.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The metadata readable without a password.
    #[must_use]
    pub fn metadata(&self) -> &Metadata {
        &self.meta
    }

    /// The access entries: who can open the archive, and how.
    #[must_use]
    pub fn accesses(&self) -> &[Access] {
        &self.meta.access
    }

    /// The access entry a password would be tried against: the one named,
    /// whatever its kind, or the only password one when `login` is `None`.
    ///
    /// Lets a caller refuse a missing or ambiguous login before asking anyone
    /// for a password.
    ///
    /// # Errors
    ///
    /// [`Error::NoSuchUser`] for an unknown login, [`Error::AmbiguousUser`]
    /// when several password entries exist and none is named, and
    /// [`Error::UnsupportedAccess`] when the archive has no password entry.
    pub fn access_for(&self, login: Option<&str>) -> Result<&Access> {
        extract::pick_access(&self.meta, login)
    }

    /// Checks a password and gives access to names and contents.
    ///
    /// `login` may be `None` when the archive has a single password entry.
    ///
    /// # Errors
    ///
    /// [`Error::WrongPassword`] when the password is not the entry's; the
    /// errors of [`Archive::access_for`]; and any error reading the file.
    pub fn unlock(&self, login: Option<&str>, password: &str) -> Result<Unlocked> {
        let key = extract::unlock(&self.meta, login, password)?;
        let mut container = Container::open(&self.path)?;
        // Absent from archives that predate the seals, and from those it was
        // removed from: `defects` and the checked readings say so.
        let seal_key = seals::archive_seal_key(&mut container, &key)?;
        Ok(Unlocked {
            archive: self.clone(),
            key,
            seal_key,
            container,
        })
    }
}

/// An archive whose password was verified.
///
/// Owns what it needs: it can outlive the [`Archive`] it came from, be
/// returned from a function or kept in a structure. The archive key it holds
/// is wiped from memory when it is dropped.
pub struct Unlocked {
    archive: Archive,
    key: ArchiveKey,
    seal_key: Option<Zeroizing<Vec<u8>>>,
    container: Container,
}

impl std::fmt::Debug for Unlocked {
    // The keys must not reach a log through `{:?}`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unlocked")
            .field("path", &self.archive.path)
            .finish_non_exhaustive()
    }
}

impl Unlocked {
    /// The archive this was unlocked from.
    #[must_use]
    pub fn archive(&self) -> &Archive {
        &self.archive
    }

    /// The archive key, for the lower-level functions of [`crate::extract`].
    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// What, in the archive as a whole, does not match its seals. Empty when
    /// everything holds.
    ///
    /// An archive without a seal key answers [`Defect::NoSealKey`] alone:
    /// none of its seals can be checked. That is an archive of the 2017
    /// format, and also one the key was removed from, which anyone can do.
    ///
    /// This is the check behind the official client's alteration warning: it
    /// says the file is not as its last writer left it, not which file
    /// inside changed. [`Unlocked::read`] answers that for each file. A seal
    /// that was removed is a defect like one that does not match.
    ///
    /// The file is read again from its path, whole.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read again or is no longer an archive.
    pub fn defects(&self) -> Result<Vec<Defect>> {
        match &self.seal_key {
            Some(seal_key) => seals::container_defects(&self.archive.path, seal_key),
            None => Ok(vec![Defect::NoSealKey]),
        }
    }

    /// Every file and directory, each parent before what it contains, with
    /// its real name and its path relative to the archive's root.
    ///
    /// The paths are safe to join to a destination directory: a name holding
    /// a separator, `..`, a control character or a drive prefix is an error,
    /// as are two entries that would land on the same path.
    ///
    /// # Errors
    ///
    /// [`Error::UnsafeFilename`], [`Error::DuplicateName`], and the hierarchy
    /// errors [`Error::OrphanEntry`], [`Error::HierarchyCycle`],
    /// [`Error::HierarchyTooDeep`] and [`Error::InvalidEntryId`]; a name that
    /// does not decrypt is one of the `Malformed` errors.
    pub fn items(&self) -> Result<Vec<Item>> {
        let meta = &self.archive.meta;
        let mut directories: HashMap<&[u8], PathBuf> = HashMap::new();
        let mut claimed: HashSet<PathBuf> = HashSet::new();
        let mut items = Vec::with_capacity(meta.entries.len());

        for entry in meta.hierarchy_order()? {
            let name = extract::safe_filename(meta, &self.key, entry)?;
            let path = if entry.is_at_root() {
                PathBuf::from(&name)
            } else {
                directories
                    .get(entry.parent_id.as_slice())
                    .ok_or_else(|| Error::OrphanEntry(hex::encode(&entry.parent_id)))?
                    .join(&name)
            };
            // Two entries with the same name in the same directory would
            // overwrite one another on extraction.
            if !claimed.insert(path.clone()) {
                return Err(Error::DuplicateName(name));
            }
            if entry.is_dir {
                directories.insert(&entry.file_id, path.clone());
            }
            items.push(Item {
                name,
                path,
                entry: entry.clone(),
            });
        }
        Ok(items)
    }

    /// Reads a file's content, refusing one whose stored stream no longer
    /// matches its seal, as the official client does.
    ///
    /// In an archive that has a seal key, a file that carries no seal is
    /// read: [`Unlocked::read_contents`] tells the two apart. An archive
    /// without a seal key is refused whole, since nothing in it can be
    /// checked; [`Unlocked::read_unverified`] reads it.
    ///
    /// # Errors
    ///
    /// Those of [`Unlocked::read_contents`].
    pub fn read(&mut self, item: &Item) -> Result<Vec<u8>> {
        Ok(self.read_contents(item)?.data)
    }

    /// Like [`Unlocked::read`], and also reports what the content seal says.
    ///
    /// The stream seal of what this returns is never [`Verdict::Altered`]:
    /// such a file is refused before anything is decrypted.
    ///
    /// # Errors
    ///
    /// [`Error::SealMismatch`] when the stream was modified after the archive
    /// was sealed, [`Error::NoSealKey`] when the archive has no seal key, and
    /// every error of [`Unlocked::read_unverified`].
    pub fn read_contents(&mut self, item: &Item) -> Result<Contents> {
        self.contents(item, true)
    }

    /// Reads a file's content and reports what its two seals say, without
    /// refusing anything on their account.
    ///
    /// For a caller that wants to decide for itself, as `oxzed extract
    /// --no-verify` does, and the only way to read an archive that has no
    /// seal key: both verdicts are then [`Verdict::Absent`], and what is
    /// returned may have been modified by anyone. A stream that was modified
    /// may still fail to decrypt or to decompress.
    ///
    /// # Errors
    ///
    /// [`Error::IsDirectory`] for a directory, [`Error::MissingStream`],
    /// [`Error::Decompression`], [`Error::SizeMismatch`] when the content is
    /// not the size the catalog declares, [`Error::UnsupportedValue`] for an
    /// encryption mode oxzed does not know, and [`Error::Io`].
    pub fn read_unverified(&mut self, item: &Item) -> Result<Contents> {
        self.contents(item, false)
    }

    fn contents(&mut self, item: &Item, refuse_altered: bool) -> Result<Contents> {
        let entry = &item.entry;
        if entry.is_dir {
            return Err(Error::IsDirectory(item.name.clone()));
        }
        // Without the seal key every verdict below would be `Absent`, and a
        // caller who refuses altered files would be handed anything.
        if refuse_altered && self.seal_key.is_none() {
            return Err(Error::NoSealKey);
        }
        let meta = &self.archive.meta;
        let stored = extract::file_stream(&mut self.container, entry)?;

        // The stream seal covers what is stored, so it is checked before
        // anything is decrypted: it is what tells a stream the creator wrote
        // from one substituted afterwards.
        let check = |seal: Option<&[u8]>, data: &[u8]| match &self.seal_key {
            Some(seal_key) => seals::check_file_seal(seal_key, &entry.file_id, seal, data),
            None => Verdict::Absent,
        };
        let stream_seal = check(entry.stream_seal.as_deref(), &stored);
        if refuse_altered && stream_seal == Verdict::Altered {
            return Err(Error::SealMismatch(item.name.clone()));
        }

        let compressed = extract::decrypt_stream(meta, &self.key, entry, &stored)?;
        let data = extract::decompress(entry, &compressed)?;
        let content_seal = check(entry.content_seal.as_deref(), &data);

        // A mismatch signals a corrupt archive or a flaw in the decryption.
        if let Some(declared) = entry.size {
            if data.len() as u64 != declared {
                return Err(Error::SizeMismatch {
                    name: item.name.clone(),
                    got: data.len() as u64,
                    declared,
                });
            }
        }
        Ok(Contents {
            data,
            stream_seal,
            content_seal,
        })
    }
}

/// A file or a directory of an unlocked archive.
#[derive(Debug, Clone)]
pub struct Item {
    name: String,
    path: PathBuf,
    entry: Entry,
}

impl Item {
    /// The real name, a single path component.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The path relative to the archive's root, directories included.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether this is a directory.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.entry.is_dir
    }

    /// The size the catalog declares for the content, in bytes.
    #[must_use]
    pub fn size(&self) -> Option<u64> {
        self.entry.size
    }

    /// When the file was last modified, as a Unix timestamp.
    #[must_use]
    pub fn modified(&self) -> Option<i64> {
        self.entry.last_write
    }

    /// The catalog entry behind this item.
    #[must_use]
    pub fn entry(&self) -> &Entry {
        &self.entry
    }
}

/// A file's content, with what its seals say about it.
#[non_exhaustive]
pub struct Contents {
    /// The decrypted, decompressed content.
    pub data: Vec<u8>,
    /// The seal of the stream as stored. [`Verdict::Altered`] means the
    /// encrypted data was modified after the archive was sealed; this is the
    /// one the official client refuses a file on.
    pub stream_seal: Verdict,
    /// The seal of the content. The official client does not check it on
    /// extraction.
    pub content_seal: Verdict,
}

impl std::fmt::Debug for Contents {
    // The content is what the archive is there to protect: its size only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Contents")
            .field("len", &self.data.len())
            .field("stream_seal", &self.stream_seal)
            .field("content_seal", &self.content_seal)
            .finish()
    }
}
