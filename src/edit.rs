//! Modifying an existing archive: adding and removing files, adding and
//! removing an access, changing a password.
//!
//! The archive is never patched in place. Every stream is read, the change is
//! applied to the metadata, and a **new container** is written next to the
//! original, sealed, read back and checked, then renamed over it. A failure
//! at any step leaves the original as it was.
//!
//! What a change touches:
//!
//! | change | `_catalog` | `_ctlfile` | file streams |
//! |---|---|---|---|
//! | add a file | one entry more | untouched | one more |
//! | remove a file | one entry less | untouched | one less |
//! | add an access | untouched | one `passworduser` more | untouched |
//! | remove an access | untouched | one access less | untouched |
//! | change a password | untouched | one `passworduser` rewrapped | untouched |
//!
//! The `_seals` pair of whichever object changed is recomputed, and so is the
//! seal stream's root digest, which covers the whole file. Everything else is
//! carried over byte for byte: the other accesses, the auxiliary property set
//! with the client's watermark and its seal pair, the seal stream and its
//! date, any stream this code does not know.
//!
//! An untouched `_ctlfile` keeps its obfuscation envelope, hence its seal:
//! re-obfuscating draws a fresh IV, which is only done when the access list
//! changes.
//!
//! None of this changes the **archive key**. Removing an access or changing
//! a password stops the old secret from opening this file; it does nothing
//! about a copy made before, nor about someone who kept the key.
//!
//! Requires the archive's secondary key, so an archive without the
//! `801c0600` block, the 2017 layout, is refused.
//!
//! The seals of the original are checked **before** anything is changed:
//! [`seals::container_defects`](crate::seals::container_defects) must find
//! nothing, and every file's stream seal must hold. Writing the archive back
//! seals it anew, and a change someone made without the password would
//! otherwise leave with seals that vouch for it.
//!
//! # Errors
//!
//! Every function here can fail the way opening an archive does, and in a
//! few ways of its own:
//!
//! - [`Error::Io`], [`Error::NotCfb`], [`Error::MissingMetadataStream`] and
//!   the `Malformed` errors when the file cannot be read or is not a sound
//!   `.zed` archive, and [`Error::Io`] again when the new file cannot be
//!   written beside it;
//! - [`Error::NoSuchUser`], [`Error::AmbiguousUser`],
//!   [`Error::UnsupportedAccess`] and [`Error::WrongPassword`] for the login
//!   and the password that open it;
//! - [`Error::Locked`] while another process modifies the same archive;
//! - [`Error::NotEditable`] when the file is read-only, when it has no seals
//!   or no secondary key, or when its metadata hold a property oxzed would
//!   drop;
//! - [`Error::Altered`] when the archive is not as its last writer sealed
//!   it, a missing seal stream included, [`Error::SealMismatch`] when a
//!   file's stream does not match its seal, and [`Error::NotEditable`] again
//!   when a file carries no stream seal;
//! - [`Error::EditCheck`] when the new archive does not read back as
//!   intended, and the errors of [`Metadata::hierarchy_order`] or
//!   [`Error::MissingStream`] when the catalog it carries over was already
//!   inconsistent.
//!
//! Whatever the error, the original is left as it was.

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;

use zeroize::Zeroizing;

use crate::atomic::Existing;
use crate::cfb::{Container, METADATA_STREAM};
use crate::create::Input;
use crate::crypto::Derivation;
use crate::error::{Error, Result};
use crate::extract;
use crate::meta::{
    AccessKind, Entry, Metadata, T_ACCESSLIST, T_FILEPROPS, T_FILES_KEY_CIPHERTEXT, T_FILE_ID,
    T_LOGIN, T_PASSWORDUSER, T_PBA_CHECKSUM, T_PBA_ITER, T_PBA_SALT, T_PBE_ITER, T_PBE_SALT,
    T_PKCS12_HASHFUNC, T_RSAUSER,
};
use crate::seals::Verdict;
use crate::tlv::{Tag, Tlv};

/// An archive read whole and unlocked, ready to be changed and written back.
struct Opened {
    meta: Metadata,
    key: extract::ArchiveKey,
    /// Login of the access that opened the archive: the one named, or the
    /// only password one. Reopening names it, since a change may add another.
    used_login: String,
    seal_key: Zeroizing<Vec<u8>>,
    /// The `_ctlfile` as stored, obfuscation envelope included.
    ctl_blob: Vec<u8>,
    catalog: Vec<u8>,
    seals: Vec<u8>,
    /// Every storage (`None`) and stream (`Some`) of the container except
    /// the metadata stream, by full path, parents first.
    nodes: Vec<(String, Option<Vec<u8>>)>,
    /// The original, locked for as long as the change lasts.
    _lock: std::fs::File,
}

/// Locks the archive against another oxzed modifying it at the same time.
///
/// Both would start from the same original and the last to finish would
/// undo the other. The second one is refused rather than made to wait: once
/// the first has put its result in place, the file the second holds is no
/// longer the archive.
#[cfg(unix)]
fn lock(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::MetadataExt;

    let file = std::fs::File::open(path)?;
    if file.try_lock().is_err() {
        return Err(Error::Locked);
    }
    // Between opening and locking, a change may have replaced the file
    // behind the name: what is locked must still be what the name leads to.
    let (held, named) = (file.metadata()?, std::fs::metadata(path)?);
    if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
        return Err(Error::Locked);
    }
    Ok(file)
}

/// Locks the archive against another oxzed modifying it at the same time.
///
/// Where a lock keeps every other handle from reading the file, this
/// process's own included, the lock is taken on a file of the temporary
/// directory named after the archive's path. That empty file is left
/// behind: removing it would let a third process lock a new one while a
/// second still holds the old.
#[cfg(not(unix))]
fn lock(path: &Path) -> Result<std::fs::File> {
    use sha2::{Digest, Sha256};

    let real = std::fs::canonicalize(path)?;
    let digest = Sha256::digest(real.as_os_str().as_encoded_bytes());
    let name = format!("oxzed-{}.lock", hex::encode(&digest[..16]));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(std::env::temp_dir().join(name))?;
    if file.try_lock().is_err() {
        return Err(Error::Locked);
    }
    Ok(file)
}

fn metadata_path() -> String {
    format!("/{METADATA_STREAM}")
}

impl Opened {
    fn read(path: &Path, login: Option<&str>, password: &str) -> Result<Self> {
        // Renaming the new file over the original would get past a
        // read-only flag; the flag says not to.
        if std::fs::metadata(path)?.permissions().readonly() {
            return Err(Error::NotEditable("the file is read-only".into()));
        }
        let _lock = lock(path)?;
        let meta = crate::read_metadata(path)?;
        let key = extract::unlock(&meta, login, password)?;
        let used_login = extract::pick_access(&meta, login)?.login.clone();

        let mut container = Container::open(path)?;
        let props = crate::oleps::parse(&container.metadata_stream()?)?;

        // The metadata stream is rebuilt with the three properties this code
        // knows. Anything else would be dropped, so it is refused instead.
        if let Some(unknown) = props
            .names()
            .into_iter()
            .find(|n| !crate::KNOWN_PROPERTIES.contains(n))
        {
            return Err(Error::NotEditable(format!(
                "its metadata hold a property oxzed does not know, {unknown:?}"
            )));
        }
        if !props.contains("_seals") {
            return Err(Error::NotEditable(
                "it has no integrity seals, the layout of the 2017 format".into(),
            ));
        }

        let ctl_blob = props.get("_ctlfile")?.to_vec();
        let catalog = props.get("_catalog")?.to_vec();
        let seals = props.get("_seals")?.to_vec();
        let ctl_plain = crate::meta::deobfuscate_ctlfile(&ctl_blob)?;
        let seal_key = crate::seals::seal_key(&ctl_plain, &key).map_err(|e| match e {
            Error::MissingField(_) => {
                Error::NotEditable("it has no secondary key to seal the change with".into())
            }
            other => other,
        })?;

        // Writing the archive back seals it anew: whatever was changed in it
        // by someone without the password would leave vouched for. The lock
        // above keeps another oxzed from changing the file in between.
        if let Some(defect) = crate::seals::container_defects(path, &seal_key)?
            .into_iter()
            .next()
        {
            return Err(Error::Altered(defect));
        }
        for entry in meta.entries.iter().filter(|e| !e.is_dir) {
            let stream = extract::file_stream(&mut container, entry)?;
            let verdict = crate::seals::check_file_seal(
                &seal_key,
                &entry.file_id,
                entry.stream_seal.as_deref(),
                &stream,
            );
            if verdict != Verdict::Valid {
                let name = extract::filename(&meta, &key, entry)
                    .unwrap_or_else(|_| hex::encode(&entry.file_id));
                return Err(match verdict {
                    Verdict::Absent => {
                        Error::NotEditable(format!("the file {name:?} carries no stream seal"))
                    }
                    _ => Error::SealMismatch(name),
                });
            }
        }

        let mut nodes = Vec::new();
        for (node, is_stream) in container.tree() {
            if node == metadata_path() {
                continue;
            }
            let data = if is_stream {
                Some(
                    container
                        .read_stream(&node)?
                        .ok_or_else(|| Error::MissingStream(node.clone()))?,
                )
            } else {
                None
            };
            nodes.push((node, data));
        }

        Ok(Opened {
            meta,
            key,
            used_login,
            seal_key,
            ctl_blob,
            catalog,
            seals,
            nodes,
            _lock,
        })
    }

    /// Writes the archive to `path`, sealed.
    fn write(&self, path: &Path) -> Result<()> {
        let seals =
            crate::seals::reseal(&self.seals, &self.seal_key, &self.ctl_blob, &self.catalog)?;
        let metadata = crate::oleps::build_with_seals(&self.ctl_blob, &self.catalog, Some(&seals))?;

        let mut comp = cfb::create(path)?;
        comp.create_stream(METADATA_STREAM)?.write_all(&metadata)?;
        for (node, data) in &self.nodes {
            match data {
                None => comp.create_storage_all(node)?,
                Some(data) => comp.create_stream(node)?.write_all(data)?,
            }
        }
        comp.flush()?;
        drop(comp);

        // The root digest covers the finished file. The seal stream itself is
        // carried over as it was, date included: only its digest changes.
        crate::seals::finalize_container(path, &self.seal_key)
    }

    /// The password derivation of the access that opened the archive, for an
    /// entry written beside it or in its place: PBKDF2 where the 2026 client
    /// wrote it, PKCS#12 over SHA-256 otherwise, PKCS#12 over SHA-1 included,
    /// which no client was seen writing.
    fn derivation(&self) -> Derivation {
        let used = self.meta.access.iter().find(|a| a.login == self.used_login);
        match used.map(|a| &a.kind) {
            Some(AccessKind::Password {
                hashfunc: Some(Derivation::Pbkdf2Sha512),
                ..
            }) => Derivation::Pbkdf2Sha512,
            _ => Derivation::Pkcs12Sha256,
        }
    }

    fn remove_stream(&mut self, entry: &Entry) {
        let names: Vec<String> = [entry.stream_name(), entry.legacy_stream_name()]
            .into_iter()
            .flatten()
            .map(|n| format!("/{n}"))
            .collect();
        self.nodes.retain(|(n, _)| !names.contains(n));
    }
}

/// Writes the changed archive beside the original, checks it, and puts it in
/// the original's place.
///
/// `check` runs on the new file, opened from scratch with the same secret,
/// before anything is replaced.
fn commit(
    path: &Path,
    opened: &Opened,
    password: &str,
    check: impl FnOnce(&Path, &Metadata, &[u8]) -> Result<()>,
) -> Result<()> {
    crate::atomic::write(path, Existing::Replace, |tmp| {
        opened.write(tmp)?;
        verify(tmp, &opened.used_login, password, check)
    })
}

/// Reopens a written archive and checks what a reader will check: the secret
/// still opens it, the seals hold, every file has its stream and its seal.
fn verify(
    path: &Path,
    login: &str,
    password: &str,
    check: impl FnOnce(&Path, &Metadata, &[u8]) -> Result<()>,
) -> Result<()> {
    let failed = |what: String| Error::EditCheck(what);

    let meta = crate::read_metadata(path)?;
    let key = extract::unlock(&meta, Some(login), password)?;
    meta.hierarchy_order()?;

    let mut container = Container::open(path)?;
    let props = crate::oleps::parse(&container.metadata_stream()?)?;
    let ctl_blob = props.get("_ctlfile")?;
    let seal_key = crate::seals::seal_key(&crate::meta::deobfuscate_ctlfile(ctl_blob)?, &key)?;

    if let Some(defect) = crate::seals::container_defects(path, &seal_key)?
        .into_iter()
        .next()
    {
        return Err(failed(defect.to_string()));
    }

    for entry in meta.entries.iter().filter(|e| !e.is_dir) {
        let stream = extract::file_stream(&mut container, entry)?;
        let verdict = crate::seals::check_file_seal(
            &seal_key,
            &entry.file_id,
            entry.stream_seal.as_deref(),
            &stream,
        );
        if verdict != Verdict::Valid {
            return Err(failed(format!(
                "the stream seal of entry {} does not match",
                hex::encode(&entry.file_id)
            )));
        }
    }

    check(path, &meta, &key)
}

/// Real names of the entries at the archive's root.
fn root_names(meta: &Metadata, key: &[u8]) -> Result<HashSet<String>> {
    meta.entries
        .iter()
        .filter(|e| e.is_at_root())
        .map(|e| extract::filename(meta, key, e))
        .collect()
}

/// Adds files at the root of an existing archive.
///
/// A name already used at the root is refused, among the inputs as well as
/// against the archive: nothing is replaced.
///
/// # Errors
///
/// [`Error::UnusableName`] for a name no reader could extract, before the
/// archive is even opened; [`Error::DuplicateName`] for a name the root
/// already holds or that two inputs share; [`Error::UnsupportedValue`] and
/// [`Error::BadFieldSize`] for encryption parameters oxzed cannot write
/// with; [`Error::Rng`] when the system has no random source; and the
/// errors [common to every change](self#errors).
pub fn add_files(
    path: impl AsRef<Path>,
    login: Option<&str>,
    password: &str,
    inputs: &[Input],
) -> Result<()> {
    let path = path.as_ref();
    crate::create::check_input_names(inputs)?;
    let mut opened = Opened::read(path, login, password)?;

    let mode = extract::encryption_mode(&opened.meta)?;
    let files_iv = extract::files_iv(&opened.meta)?;

    let mut names = root_names(&opened.meta, &opened.key)?;
    let mut halfanons = crate::create::Halfanon::default();
    for taken in opened
        .meta
        .entries
        .iter()
        .filter_map(|e| e.halfanon.as_deref())
    {
        halfanons.seen(taken);
    }
    let now = crate::create::now_unix();

    let mut catalog = Tlv::parse(&opened.catalog)?.encode();
    for input in inputs {
        if !names.insert(input.name.clone()) {
            return Err(Error::DuplicateName(input.name.clone()));
        }
        let halfanon = halfanons.next(&input.name);
        let file = crate::create::new_file(
            mode,
            &opened.key,
            &opened.seal_key,
            &files_iv,
            &input.name,
            &halfanon,
            &input.data,
            now,
            input.modified,
        )?;
        catalog.extend(file.entry);
        opened
            .nodes
            .push((format!("/{}", file.stream_name), Some(file.stream)));
    }
    opened.catalog = catalog;

    commit(path, &opened, password, |new, meta, key| {
        let mut container = Container::open(new)?;
        for input in inputs {
            let entry = meta
                .entries
                .iter()
                .filter(|e| e.is_at_root() && !e.is_dir)
                .find(|e| extract::filename(meta, key, e).ok().as_deref() == Some(&input.name))
                .ok_or_else(|| Error::EditCheck(format!("{:?} is missing", input.name)))?;
            if extract::file_contents(&mut container, meta, key, entry)? != input.data {
                return Err(Error::EditCheck(format!(
                    "{:?} does not read back as it was given",
                    input.name
                )));
            }
        }
        Ok(())
    })
}

/// Full path of every entry, directories included, with `/` as separator.
fn entry_paths<'a>(meta: &'a Metadata, key: &[u8]) -> Result<Vec<(String, &'a Entry)>> {
    let mut dirs: std::collections::HashMap<&[u8], String> = std::collections::HashMap::new();
    let mut out = Vec::with_capacity(meta.entries.len());
    // Parents come before their children in this order.
    for entry in meta.hierarchy_order()? {
        let name = extract::filename(meta, key, entry)?;
        let full = match dirs.get(entry.parent_id.as_slice()) {
            Some(parent) => format!("{parent}/{name}"),
            None => name,
        };
        if entry.is_dir {
            dirs.insert(&entry.file_id, full.clone());
        }
        out.push((full, entry));
    }
    Ok(out)
}

/// Removes files from an archive, each named by its path inside it, such as
/// `notes.txt` or `folder/notes.txt`.
///
/// All the names are resolved before anything is written: one that matches
/// nothing, or a directory, fails the whole call. Returns the paths removed.
///
/// # Errors
///
/// [`Error::NoSuchFile`] for a name that matches no entry and
/// [`Error::IsDirectory`] for one that matches a directory; the errors of
/// [`Metadata::hierarchy_order`] when the paths cannot be built; and the
/// errors [common to every change](self#errors).
pub fn remove_files(
    path: impl AsRef<Path>,
    login: Option<&str>,
    password: &str,
    names: &[impl AsRef<str>],
) -> Result<Vec<String>> {
    let path = path.as_ref();
    let mut opened = Opened::read(path, login, password)?;

    let mut doomed: Vec<Vec<u8>> = Vec::new();
    let mut removed = Vec::new();
    {
        let paths = entry_paths(&opened.meta, &opened.key)?;
        for name in names {
            let name = name.as_ref();
            let wanted = name.trim_start_matches("./").trim_matches('/');
            let (full, entry) = paths
                .iter()
                .find(|(p, _)| p == wanted)
                .ok_or_else(|| Error::NoSuchFile(name.to_string()))?;
            if entry.is_dir {
                return Err(Error::IsDirectory(name.to_string()));
            }
            if !doomed.contains(&entry.file_id) {
                doomed.push(entry.file_id.clone());
                removed.push(full.clone());
            }
        }
    }

    let mut catalog = Tlv::parse(&opened.catalog)?;
    let mut kept = Vec::with_capacity(catalog.fields.len());
    for field in catalog.fields.drain(..) {
        let is_doomed = field.tag == T_FILEPROPS
            && Tlv::parse(&field.value)?
                .get(T_FILE_ID)
                .is_some_and(|id| doomed.iter().any(|d| d == id));
        if !is_doomed {
            kept.push(field);
        }
    }
    catalog.fields = kept;
    opened.catalog = catalog.encode();

    let entries: Vec<Entry> = std::mem::take(&mut opened.meta.entries);
    for entry in entries.iter().filter(|e| doomed.contains(&e.file_id)) {
        opened.remove_stream(entry);
    }
    opened.meta.entries = entries;

    let expected = opened.meta.entries.len() - doomed.len();
    commit(path, &opened, password, |_, meta, _| {
        if meta.entries.len() != expected
            || meta.entries.iter().any(|e| doomed.contains(&e.file_id))
        {
            return Err(Error::EditCheck("a removed file is still listed".into()));
        }
        Ok(())
    })?;
    Ok(removed)
}

/// Adds a password access to an archive: a second person, or a second
/// password, that opens it.
///
/// The archive key is wrapped once more, for the new access; no file is
/// re-encrypted. The new entry uses the password derivation of the access
/// that opened the archive, so an archive of the 2026 client gets PBKDF2 and
/// one of the 2025 client PKCS#12. It carries no privilege field, as the
/// users the client adds.
///
/// # Errors
///
/// [`Error::BadLogin`] for a new login that is empty or holds a control
/// character, before the archive is even opened; [`Error::UserExists`] when
/// an access already carries it; [`Error::MissingField`] when the archive has
/// no access list to extend; [`Error::Rng`] when the system has no random
/// source; and the errors [common to every change](self#errors).
pub fn add_password_access(
    path: impl AsRef<Path>,
    login: Option<&str>,
    password: &str,
    new_login: &str,
    new_password: &str,
) -> Result<()> {
    let path = path.as_ref();
    crate::create::check_login(new_login)?;
    let mut opened = Opened::read(path, login, password)?;

    if opened.meta.access.iter().any(|a| a.login == new_login) {
        return Err(Error::UserExists(new_login.to_string()));
    }

    let access = crate::create::build_password_access(
        opened.derivation(),
        new_login,
        new_password,
        &opened.key,
        crate::create::now_unix(),
        false,
    )?;

    let mut ctl = Tlv::parse(&crate::meta::deobfuscate_ctlfile(&opened.ctl_blob)?)?;
    let list = ctl
        .fields
        .iter_mut()
        .find(|f| f.tag == T_ACCESSLIST)
        .ok_or(Error::MissingField("accesslist"))?;
    list.value = Tlv::parse(&list.value)?.encode();
    list.value.extend(access);
    opened.ctl_blob = crate::meta::obfuscate_ctlfile(&ctl.encode())?;

    let expected = opened.meta.access.len() + 1;
    commit(path, &opened, password, |new, meta, key| {
        if meta.access.len() != expected {
            return Err(Error::EditCheck("the new access is not listed".into()));
        }
        // The new secret must open the archive onto the same key.
        let again = extract::unlock(&crate::read_metadata(new)?, Some(new_login), new_password)?;
        if again.as_slice() != key {
            return Err(Error::EditCheck(
                "the new access does not give the archive key".into(),
            ));
        }
        Ok(())
    })
}

/// The access list of a plaintext `_ctlfile`, split into its entries, with
/// what is needed to put it back.
struct AccessList {
    ctl: Tlv,
    list: Tlv,
}

impl AccessList {
    fn read(opened: &Opened) -> Result<Self> {
        let ctl = Tlv::parse(&crate::meta::deobfuscate_ctlfile(&opened.ctl_blob)?)?;
        let list = ctl
            .get_sub(T_ACCESSLIST)?
            .ok_or(Error::MissingField("accesslist"))?;
        Ok(AccessList { ctl, list })
    }

    /// Positions, in the list, of the access entries with this login.
    fn find(&self, login: &str) -> Result<Vec<usize>> {
        let mut found = Vec::new();
        for (i, field) in self.list.fields.iter().enumerate() {
            if field.tag != T_PASSWORDUSER && field.tag != T_RSAUSER {
                continue;
            }
            let name = Tlv::parse(&field.value)?
                .get(T_LOGIN)
                .map(crate::tlv::as_utf16);
            if name.as_deref() == Some(login) {
                found.push(i);
            }
        }
        Ok(found)
    }

    /// The `_ctlfile` with this list, obfuscated again.
    fn store(mut self) -> Result<Vec<u8>> {
        let encoded = self.list.encode();
        let field = self
            .ctl
            .fields
            .iter_mut()
            .find(|f| f.tag == T_ACCESSLIST)
            .ok_or(Error::MissingField("accesslist"))?;
        field.value = encoded;
        crate::meta::obfuscate_ctlfile(&self.ctl.encode())
    }
}

/// Removes an access from an archive, password or certificate, by its login.
///
/// The access that opened the archive cannot remove itself: that keeps at
/// least one working secret, and lets the result be checked with it. A
/// mandatory access, the mark of a recovery key, is refused too.
///
/// The archive key does not change. The removed secret no longer opens this
/// file, but still opens any copy made before.
///
/// # Errors
///
/// [`Error::NoSuchUser`] when no access carries the login to remove,
/// [`Error::RemovingOwnAccess`] when it is the one that opened the archive,
/// [`Error::MandatoryAccess`] when the archive's policy keeps it, and
/// [`Error::NotEditable`] when several entries carry it; [`Error::Rng`] when
/// the system has no random source; and the errors
/// [common to every change](self#errors).
pub fn remove_access(
    path: impl AsRef<Path>,
    login: Option<&str>,
    password: &str,
    doomed: &str,
) -> Result<()> {
    let path = path.as_ref();
    let mut opened = Opened::read(path, login, password)?;

    let access = opened
        .meta
        .access
        .iter()
        .find(|a| a.login == doomed)
        .ok_or_else(|| Error::NoSuchUser(doomed.to_string()))?;
    if doomed == opened.used_login {
        return Err(Error::RemovingOwnAccess(doomed.to_string()));
    }
    if access.is_mandatory {
        return Err(Error::MandatoryAccess(doomed.to_string()));
    }

    let mut accesses = AccessList::read(&opened)?;
    let at = accesses.find(doomed)?;
    if at.len() != 1 {
        return Err(Error::NotEditable(format!(
            "{} access entries are named {doomed:?}",
            at.len()
        )));
    }
    accesses.list.fields.remove(at[0]);
    opened.ctl_blob = accesses.store()?;

    let expected = opened.meta.access.len() - 1;
    commit(path, &opened, password, |_, meta, _| {
        if meta.access.len() != expected || meta.access.iter().any(|a| a.login == doomed) {
            return Err(Error::EditCheck(
                "the removed access is still listed".into(),
            ));
        }
        Ok(())
    })
}

/// Fields of a `passworduser` entry that depend on the password: the wrapped
/// archive key, the derivation and its parameters, the verifier.
const PASSWORD_FIELDS: [Tag; 9] = [
    T_FILES_KEY_CIPHERTEXT,
    Tag::new([0x80, 0x75, 0x02, 0x00]),
    T_PBE_SALT,
    T_PBE_ITER,
    T_PKCS12_HASHFUNC,
    T_PBA_CHECKSUM,
    T_PBA_SALT,
    T_PBA_ITER,
    Tag::new([0x80, 0x7c, 0x02, 0x00]),
];

/// Changes the password of the access that opens the archive.
///
/// The archive key is wrapped again under the new password, with fresh
/// salts; the entry keeps its login, its privileges and its date. The
/// derivation stays the entry's own, except PKCS#12 over SHA-1, which no
/// client was seen writing and which becomes SHA-256.
///
/// The archive key does not change: the old password no longer opens this
/// file, but still opens any copy made before.
///
/// # Errors
///
/// [`Error::NotEditable`] when several password entries carry the login,
/// [`Error::MissingField`] when the entry lacks one of the fields to
/// replace, [`Error::Rng`] when the system has no random source, and the
/// errors [common to every change](self#errors).
pub fn change_password(
    path: impl AsRef<Path>,
    login: Option<&str>,
    password: &str,
    new_password: &str,
) -> Result<()> {
    let path = path.as_ref();
    let mut opened = Opened::read(path, login, password)?;
    let user = opened.used_login.clone();

    let mut accesses = AccessList::read(&opened)?;
    let at: Vec<usize> = accesses
        .find(&user)?
        .into_iter()
        .filter(|&i| accesses.list.fields[i].tag == T_PASSWORDUSER)
        .collect();
    if at.len() != 1 {
        return Err(Error::NotEditable(format!(
            "{} password access entries are named {user:?}",
            at.len()
        )));
    }

    // A fresh entry gives the password-dependent fields; they replace the
    // old ones in place, so every other field stays as the creator wrote it.
    let fresh = crate::create::build_password_access(
        opened.derivation(),
        &user,
        new_password,
        &opened.key,
        crate::create::now_unix(),
        false,
    )?;
    let fresh = Tlv::parse(&fresh)?
        .get_sub(T_PASSWORDUSER)?
        .ok_or(Error::MissingField("passworduser"))?;

    let mut entry = Tlv::parse(&accesses.list.fields[at[0]].value)?;
    for tag in PASSWORD_FIELDS {
        let value = fresh
            .get(tag)
            .ok_or(Error::MissingField("a password field"))?;
        let field = entry
            .fields
            .iter_mut()
            .find(|f| f.tag == tag)
            .ok_or(Error::MissingField("a password field of the access entry"))?;
        field.value = value.to_vec();
    }
    accesses.list.fields[at[0]].value = entry.encode();
    opened.ctl_blob = accesses.store()?;

    let old_key = opened.key.clone();
    let expected = opened.meta.access.len();
    commit(path, &opened, new_password, |_, meta, key| {
        if meta.access.len() != expected || key != old_key.as_slice() {
            return Err(Error::EditCheck(
                "the new password does not give the archive key".into(),
            ));
        }
        if extract::unlock(meta, Some(&user), password).is_ok() && password != new_password {
            return Err(Error::EditCheck("the old password still opens it".into()));
        }
        Ok(())
    })
}
