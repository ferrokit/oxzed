//! Raw AES primitives, shared by the end-of-stream handlers.
//!
//! No padding is applied here: ZED! never uses any for content, and sizes that
//! are not multiples of 16 are handled by `stream` or `cts`. The only
//! exceptions are the archive key and the secondary key, wrapped in CBC with
//! PKCS#7 padding, which `crate::extract` handles.

use aes::cipher::{
    block_padding::NoPadding, BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt,
    BlockModeEncrypt, KeyInit, KeyIvInit,
};

use crate::crypto::BLOCK;
use crate::error::{Error, Result};

fn bad_key(len: usize) -> Error {
    Error::BadFieldSize {
        field: "AES key",
        len,
        expected: "16, 24 or 32",
    }
}

/// Applies a generic operation according to the key size.
macro_rules! by_key_size {
    ($key:expr, $f:ident $(, $arg:expr)*) => {
        match $key.len() {
            16 => $f::<aes::Aes128>($key $(, $arg)*),
            24 => $f::<aes::Aes192>($key $(, $arg)*),
            32 => $f::<aes::Aes256>($key $(, $arg)*),
            n => Err(bad_key(n)),
        }
    };
}

/// AES-CBC decryption of whole blocks, without padding.
///
/// # Errors
///
/// [`Error::BadFieldSize`] for a key that is not 16, 24 or 32 bytes, or data
/// that is not a whole number of blocks.
pub fn cbc_decrypt(key: &[u8], iv: &[u8; BLOCK], data: &[u8]) -> Result<Vec<u8>> {
    fn run<C>(key: &[u8], iv: &[u8; BLOCK], data: &[u8]) -> Result<Vec<u8>>
    where
        C: BlockCipherDecrypt + KeyInit,
        cbc::Decryptor<C>: KeyIvInit + BlockModeDecrypt,
    {
        let mut buf = data.to_vec();
        let dec = <cbc::Decryptor<C> as KeyIvInit>::new_from_slices(key, iv)
            .map_err(|_| bad_key(key.len()))?;
        dec.decrypt_padded::<NoPadding>(&mut buf)
            .map_err(|e| Error::Damaged(format!("CBC decryption: {e}")))?;
        Ok(buf)
    }
    by_key_size!(key, run, iv, data)
}

/// AES-CBC encryption of whole blocks, without padding.
///
/// # Errors
///
/// As [`cbc_decrypt`].
pub fn cbc_encrypt(key: &[u8], iv: &[u8; BLOCK], data: &[u8]) -> Result<Vec<u8>> {
    fn run<C>(key: &[u8], iv: &[u8; BLOCK], data: &[u8]) -> Result<Vec<u8>>
    where
        C: BlockCipherEncrypt + KeyInit,
        cbc::Encryptor<C>: KeyIvInit + BlockModeEncrypt,
    {
        let mut buf = data.to_vec();
        let enc = <cbc::Encryptor<C> as KeyIvInit>::new_from_slices(key, iv)
            .map_err(|_| bad_key(key.len()))?;
        let n = buf.len();
        enc.encrypt_padded::<NoPadding>(&mut buf, n)
            .map_err(|e| Error::Damaged(format!("CBC encryption: {e}")))?;
        Ok(buf)
    }
    by_key_size!(key, run, iv, data)
}

/// AES encryption of a single block.
///
/// # Errors
///
/// [`Error::BadFieldSize`] for a key or a block of the wrong size.
pub fn ecb_encrypt_block(key: &[u8], block: &[u8]) -> Result<[u8; BLOCK]> {
    fn run<C>(key: &[u8], b: &mut [u8; BLOCK]) -> Result<()>
    where
        C: BlockCipherEncrypt<BlockSize = aes::cipher::consts::U16> + KeyInit,
    {
        C::new_from_slice(key)
            .map_err(|_| bad_key(key.len()))?
            .encrypt_block(b.into());
        Ok(())
    }
    let mut b: [u8; BLOCK] = block.try_into().map_err(|_| Error::BadFieldSize {
        field: "AES block",
        len: block.len(),
        expected: "16",
    })?;
    by_key_size!(key, run, &mut b)?;
    Ok(b)
}

/// AES decryption of a single block.
///
/// # Errors
///
/// As [`ecb_encrypt_block`].
pub fn ecb_decrypt_block(key: &[u8], block: &[u8]) -> Result<[u8; BLOCK]> {
    fn run<C>(key: &[u8], b: &mut [u8; BLOCK]) -> Result<()>
    where
        C: BlockCipherDecrypt<BlockSize = aes::cipher::consts::U16> + KeyInit,
    {
        C::new_from_slice(key)
            .map_err(|_| bad_key(key.len()))?
            .decrypt_block(b.into());
        Ok(())
    }
    let mut b: [u8; BLOCK] = block.try_into().map_err(|_| Error::BadFieldSize {
        field: "AES block",
        len: block.len(),
        expected: "16",
    })?;
    by_key_size!(key, run, &mut b)?;
    Ok(b)
}
