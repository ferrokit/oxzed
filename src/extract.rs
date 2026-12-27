//! Password authentication and content decryption.

use std::io::Read;

use zeroize::Zeroizing;

use crate::cfb::Container;
use crate::crypto::kdf;
use crate::crypto::{block, stream};
use crate::error::{Error, Result};
use crate::meta::{Access, AccessKind, Entry, Metadata};

/// Decrypted archive key. Wiped from memory when dropped.
pub type ArchiveKey = Zeroizing<Vec<u8>>;

/// Checks the password and decrypts the archive key.
///
/// Authentication happens in two steps, as the format intends: a PBA
/// derivation yields a verifier compared with `pba_checksum`, then a PBE
/// derivation yields the key and IV that decrypt the archive key.
///
/// The verifier tells "wrong password" apart from a corrupt archive, instead
/// of letting decryption produce inconsistent bytes.
pub fn unlock(meta: &Metadata, login: Option<&str>, password: &str) -> Result<ArchiveKey> {
    let access = pick_access(meta, login)?;

    let AccessKind::Password {
        hashfunc,
        hashfunc_code,
        pbe_iter,
        pba_iter,
        pbe_salt,
        pba_salt,
        pba_checksum,
    } = &access.kind
    else {
        return Err(Error::UnsupportedAccess(
            "this access entry uses an RSA key; certificate access is not implemented yet".into(),
        ));
    };

    let hash = hashfunc.ok_or_else(|| Error::UnsupportedValue {
        field: "pkcs12_hashfunc",
        value: hashfunc_code.unwrap_or(0),
    })?;
    let pbe_iter = pbe_iter.ok_or(Error::MissingField("pbe_iter"))?;
    let pba_iter = pba_iter.ok_or(Error::MissingField("pba_iter"))?;

    // The key is cut to the archive's actual strength (16 for AES-128).
    let strength = meta.global.strength_bytes as usize;
    if !matches!(strength, 16 | 24 | 32) {
        return Err(Error::UnsupportedValue {
            field: "encryption_strength",
            value: meta.global.strength_bytes,
        });
    }

    // PBA for the password check, PBE for the key and IV decrypting the
    // archive key.
    let derived = kdf::password_keys(
        hash,
        password,
        strength,
        pba_checksum.len().max(8),
        pbe_salt,
        pbe_iter,
        pba_salt,
        pba_iter,
    );
    if derived.verifier.as_slice() != pba_checksum.as_slice() {
        return Err(Error::WrongPassword);
    }

    // The only part of the format that uses padding: PKCS#7.
    let padded = block::cbc_decrypt(&derived.key, &derived.iv, &access.files_key_ciphertext)?;
    Ok(Zeroizing::new(strip_pkcs7(padded)?))
}

/// The access entry a secret will be tried against: the one named, or the
/// only password one. Needs no secret, so a caller can refuse a missing or
/// ambiguous login before asking for a password.
pub fn pick_access<'a>(meta: &'a Metadata, login: Option<&str>) -> Result<&'a Access> {
    match login {
        Some(l) => meta
            .access
            .iter()
            .find(|a| a.login == l)
            .ok_or_else(|| Error::NoSuchUser(l.to_string())),
        None => {
            let mut pw = meta
                .access
                .iter()
                .filter(|a| matches!(a.kind, AccessKind::Password { .. }));
            match (pw.next(), pw.next()) {
                (Some(a), None) => Ok(a),
                (Some(_), Some(_)) => Err(Error::AmbiguousUser(
                    meta.access.iter().map(|a| a.login.clone()).collect(),
                )),
                (None, _) => Err(Error::UnsupportedAccess(
                    "no password access entry in this archive".into(),
                )),
            }
        }
    }
}

pub(crate) fn strip_pkcs7(mut data: Vec<u8>) -> Result<Vec<u8>> {
    let pad = *data
        .last()
        .ok_or_else(|| Error::MalformedTlv("decrypted archive key is empty".into()))?
        as usize;
    if pad == 0 || pad > 16 || pad > data.len() {
        return Err(Error::MalformedTlv(format!(
            "invalid PKCS#7 padding ({pad}) on the archive key"
        )));
    }
    data.truncate(data.len() - pad);
    Ok(data)
}

/// Decrypts the real name of an entry, **as stored**.
///
/// The name comes from the archive, i.e. from a source the caller does not
/// control: it may contain path separators, `..`, control characters or a
/// reserved name. To write to disk, use [`safe_filename`] instead.
pub fn filename(meta: &Metadata, key: &[u8], entry: &Entry) -> Result<String> {
    let mode = meta.global.mode.ok_or(Error::UnsupportedValue {
        field: "encryption_mode",
        value: meta.global.mode_code,
    })?;
    let iv = entry_iv(meta, entry)?;
    let raw = mode.decrypt(key, &iv, &entry.filename_ciphertext)?;
    Ok(crate::tlv::as_utf16(&raw))
}

pub(crate) fn files_iv(meta: &Metadata) -> Result<[u8; 16]> {
    meta.global
        .files_iv
        .as_slice()
        .try_into()
        .map_err(|_| Error::BadFieldSize {
            field: "files_iv",
            len: meta.global.files_iv.len(),
            expected: "16",
        })
}

/// Per-entry IV: `files_iv XOR file_id`.
///
/// **Diverges from the 2017 specification and from `zedie.py`**, which use
/// `files_iv` as is for every file. ZED! 2025 archives diversify the IV per
/// file. Deduced by solving: in CBC, known plaintext and ciphertext give the
/// IV, and XORing the result with `files_iv` reproduces exactly the `file_id`
/// of the fixture's three files. Validated by byte-for-byte extraction (see
/// `tests/roundtrip.rs`).
///
/// This also explains the spec's remark that "all files share the same IV":
/// it was only true of the 2017 versions.
fn entry_iv(meta: &Metadata, entry: &Entry) -> Result<[u8; 16]> {
    let base = files_iv(meta)?;
    let id: [u8; 16] = entry
        .file_id
        .as_slice()
        .try_into()
        .map_err(|_| Error::BadFieldSize {
            field: "file_id",
            len: entry.file_id.len(),
            expected: "16",
        })?;
    let mut iv = base;
    for (b, k) in iv.iter_mut().zip(id) {
        *b ^= k;
    }
    Ok(iv)
}

/// Decrypts an entry's name and rejects those that would allow writing
/// outside the destination directory.
///
/// Rejected: path separators (both kinds), `.` and `..`, empty names, control
/// characters, and Windows-style absolute paths (`C:` ...). Rejecting is
/// preferred over sanitising: a silently altered name would mislead the user
/// about what was extracted.
pub fn safe_filename(meta: &Metadata, key: &[u8], entry: &Entry) -> Result<String> {
    let name = filename(meta, key, entry)?;
    let reject = |reason: &str| {
        Err(Error::UnsafeFilename {
            name: name.clone(),
            reason: reason.to_string(),
        })
    };

    match name_defect(&name) {
        Some(reason) => reject(reason),
        None => Ok(name),
    }
}

/// Why a name cannot be written to disk as a single path component, if it
/// cannot. `create` and `add` refuse the same names, so that oxzed never
/// stores a file it would then refuse to extract.
pub fn name_defect(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        return Some("empty name");
    }
    if name.contains('/') || name.contains('\\') {
        return Some("contains a path separator");
    }
    if name == "." || name == ".." {
        return Some("refers to the parent or current directory");
    }
    if name.chars().any(char::is_control) {
        return Some("contains a control character");
    }
    // `C:stuff` would be interpreted as an absolute path on Windows.
    if name.len() >= 2 && name.as_bytes()[1] == b':' {
        return Some("looks like a Windows absolute path");
    }
    None
}

/// Decrypts and decompresses a file's content.
///
/// The stream is split into 512-byte chunks, each encrypted with its own IV
/// derived from the chunk number. The resulting plaintext is a single zlib
/// stream that crosses chunk boundaries, so it is decompressed as a whole
/// rather than chunk by chunk.
///
/// The catalog declares the plaintext size, and decompression **stops there**:
/// a few kilobytes of zlib can otherwise expand to gigabytes, and the archive
/// is an input the caller does not control. Content that runs past the
/// declared size is an error, not a truncation.
pub fn file_contents(
    container: &mut Container,
    meta: &Metadata,
    key: &[u8],
    entry: &Entry,
) -> Result<Vec<u8>> {
    let compressed = file_compressed(container, meta, key, entry)?;
    decompress(entry, &compressed)
}

/// Inflates a file's decrypted stream, never past the declared size.
///
/// Separate from [`file_contents`] for callers that need the stored stream as
/// well, to check its seal, and should not read it twice.
pub fn decompress(entry: &Entry, compressed: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let decoder = flate2::read::ZlibDecoder::new(compressed);
    match entry.size {
        Some(declared) => {
            // One byte more than declared is enough to tell an overrun.
            decoder
                .take(declared.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|e| Error::Decompression(e.to_string()))?;
            if out.len() as u64 > declared {
                return Err(Error::Decompression(format!(
                    "content exceeds the {declared} bytes declared by the catalog"
                )));
            }
        }
        None => {
            let mut decoder = decoder;
            decoder
                .read_to_end(&mut out)
                .map_err(|e| Error::Decompression(e.to_string()))?;
        }
    }
    Ok(out)
}

/// Decrypts a file's stream without decompressing it.
///
/// Exposed so that re-encryption can be checked byte for byte: comparing
/// decompressed plaintext would prove nothing about our encryption layer,
/// since two zlib compressors rarely produce the same bytes.
pub fn file_compressed(
    container: &mut Container,
    meta: &Metadata,
    key: &[u8],
    entry: &Entry,
) -> Result<Vec<u8>> {
    let encrypted = file_stream(container, entry)?;
    decrypt_stream(meta, key, entry, &encrypted)
}

/// A file's stream exactly as the archive stores it: compressed, then
/// encrypted. This is what the entry's stream seal covers.
pub fn file_stream(container: &mut Container, entry: &Entry) -> Result<Vec<u8>> {
    let name = entry
        .stream_name()
        .ok_or_else(|| Error::MalformedTlv("file_id is not 16 bytes".into()))?;
    if let Some(stream) = container.read_stream(&name)? {
        return Ok(stream);
    }
    // Archives written by early versions of oxzed or by a `zedie.py`-like tool name the
    // stream with every trailing zero byte stripped.
    if let Some(legacy) = entry.legacy_stream_name() {
        if let Some(stream) = container.read_stream(&legacy)? {
            return Ok(stream);
        }
    }
    Err(Error::MissingStream(name))
}

/// Decrypts a stored stream, the inverse of [`encrypt_stream`].
pub fn decrypt_stream(
    meta: &Metadata,
    key: &[u8],
    entry: &Entry,
    encrypted: &[u8],
) -> Result<Vec<u8>> {
    let mode = meta.global.mode.ok_or(Error::UnsupportedValue {
        field: "encryption_mode",
        value: meta.global.mode_code,
    })?;
    let iv = entry_iv(meta, entry)?;

    let mut compressed = Vec::with_capacity(encrypted.len());
    for (n, chunk) in encrypted.chunks(stream::CHUNK).enumerate() {
        let chunk_iv = stream::chunk_iv(key, &iv, n as u64)?;
        compressed.extend(mode.decrypt(key, &chunk_iv, chunk)?);
    }
    Ok(compressed)
}

/// Re-encrypts a file stream, the exact inverse of [`file_compressed`].
///
/// Used for archive creation, and to prove that our encryption reproduces the
/// official client's byte for byte.
pub fn encrypt_stream(
    meta: &Metadata,
    key: &[u8],
    entry: &Entry,
    compressed: &[u8],
) -> Result<Vec<u8>> {
    let mode = meta.global.mode.ok_or(Error::UnsupportedValue {
        field: "encryption_mode",
        value: meta.global.mode_code,
    })?;
    let iv = entry_iv(meta, entry)?;

    let mut out = Vec::with_capacity(compressed.len());
    for (n, chunk) in compressed.chunks(stream::CHUNK).enumerate() {
        let chunk_iv = stream::chunk_iv(key, &iv, n as u64)?;
        out.extend(mode.encrypt(key, &chunk_iv, chunk)?);
    }
    Ok(out)
}
