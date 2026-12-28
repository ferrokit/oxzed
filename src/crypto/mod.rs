//! ZED! cryptographic primitives.
//!
//! No constant is invented here: all of them come from `references/zed.md`
//! and were verified on an archive produced by the 2025 official client.

pub mod block;
pub mod cts;
pub mod kdf;
pub mod mac;
pub mod stream;

use crate::error::Result;

/// The AES block size, in bytes.
pub const BLOCK: usize = 16;

/// Ciphertext shorter than 17 bytes: the format mandates "STREAM" whatever
/// the declared mode, because CTS requires at least two blocks.
const CTS_MIN: usize = 16;

impl EncryptionMode {
    /// Decrypts according to the archive mode, applying the fallback rule.
    pub fn decrypt(self, key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::CbcStream => stream::decrypt(key, iv, data),
            Self::CbcCts if data.len() <= CTS_MIN => stream::decrypt(key, iv, data),
            Self::CbcCts => cts::decrypt(key, iv, data),
        }
    }

    /// Encrypts according to the archive mode, applying the same rule.
    pub fn encrypt(self, key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::CbcStream => stream::encrypt(key, iv, data),
            Self::CbcCts if data.len() <= CTS_MIN => stream::encrypt(key, iv, data),
            Self::CbcCts => cts::encrypt(key, iv, data),
        }
    }

    /// Decrypts a file's stream: [`stream::CHUNK`]-byte chunks, each under
    /// the IV [`stream::chunk_iv`] derives from `iv` and its number.
    pub fn decrypt_chunks(self, key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
        by_chunks(key, iv, data, |chunk_iv, chunk| {
            self.decrypt(key, chunk_iv, chunk)
        })
    }

    /// Encrypts a file's stream, the inverse of
    /// [`EncryptionMode::decrypt_chunks`].
    pub fn encrypt_chunks(self, key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>> {
        by_chunks(key, iv, data, |chunk_iv, chunk| {
            self.encrypt(key, chunk_iv, chunk)
        })
    }
}

/// Runs `each` over the chunks of a file's stream, with the IV of each.
///
/// No padding in either direction, so the chunks fall at the same offsets in
/// the plaintext and in the ciphertext.
fn by_chunks(
    key: &[u8],
    iv: &[u8; 16],
    data: &[u8],
    each: impl Fn(&[u8; 16], &[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    for (n, chunk) in data.chunks(stream::CHUNK).enumerate() {
        let chunk_iv = stream::chunk_iv(key, iv, n as u64)?;
        out.extend(each(&chunk_iv, chunk)?);
    }
    Ok(out)
}

/// Static AES-128 key obfuscating the `_ctlfile`.
///
/// This is not a user secret: it is published in the specification and
/// protects nothing but the readability of the access list. It allows reading
/// an archive's metadata **without a password**.
///
/// Verified valid on a ZED! FREE 2025.1.14 archive.
pub const CTLFILE_STATIC_KEY: [u8; 16] = [
    0x37, 0xF1, 0x3C, 0xF8, 0x1C, 0x78, 0x0A, 0xF2, 0x6B, 0x6A, 0x52, 0x65, 0x4F, 0x79, 0x4A, 0xEF,
];

/// Version of the `_ctlfile` envelope, written right after the opening
/// delimiter.
///
/// The 2017 specification states `0100`; archives produced by the 2025 client
/// carry **`0200`**, and that client **rejects** an archive marked `0100`
/// ("Invalid or unsupported encrypted data"). Reading accepts both; writing
/// emits version 2.
pub const CTLFILE_VERSION: [u8; 2] = [0x02, 0x00];

/// The envelope version of the 2017 specification, still accepted on reading.
pub const CTLFILE_VERSION_LEGACY: [u8; 2] = [0x01, 0x00];

/// Static delimiter framing the `_ctlfile`.
pub const CTLFILE_DELIMITER: [u8; 16] = [
    0x07, 0x65, 0x92, 0x1A, 0x2A, 0x07, 0x74, 0x53, 0x47, 0x52, 0x07, 0x33, 0x61, 0x71, 0x93, 0x00,
];

/// Global encryption mode of the archive (`encryption_mode` field).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncryptionMode {
    /// 103, "STREAM" end-of-stream handler.
    CbcStream,
    /// 104, ciphertext stealing (CBC-CS3).
    CbcCts,
}

impl EncryptionMode {
    /// The mode a stored code names, if oxzed knows it.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            103 => Some(Self::CbcStream),
            104 => Some(Self::CbcCts),
            _ => None,
        }
    }

    /// A name to show to a person.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::CbcStream => "AES-CBC-STREAM",
            Self::CbcCts => "AES-CBC-CTS",
        }
    }
}

/// Password derivation named by `pkcs12_hashfunc`.
///
/// The field's name dates from when it only chose the hash of the PKCS#12
/// derivation. Code 43 selects a different derivation altogether.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Derivation {
    /// PKCS#12 appendix B over SHA-1.
    Pkcs12Sha1,
    /// PKCS#12 appendix B over SHA-256.
    Pkcs12Sha256,
    /// PBKDF2 with HMAC-SHA-512, what ZED! FREE 2026.3.6 writes.
    Pbkdf2Sha512,
}

impl Derivation {
    /// The derivation a stored code names, if oxzed knows it.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            21 => Some(Self::Pkcs12Sha1),
            22 => Some(Self::Pkcs12Sha256),
            // Established on archives written by ZED! FREE 2026.3.6, see
            // `kdf::pbkdf2_hmac_sha512`.
            43 => Some(Self::Pbkdf2Sha512),
            _ => None,
        }
    }

    /// A name to show to a person.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Pkcs12Sha1 => "PKCS#12 SHA-1",
            Self::Pkcs12Sha256 => "PKCS#12 SHA-256",
            Self::Pbkdf2Sha512 => "PBKDF2 HMAC-SHA-512",
        }
    }
}
