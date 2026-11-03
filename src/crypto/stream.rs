//! ZED! "STREAM" end-of-stream handler.
//!
//! ZED! adds no padding: the ciphertext is exactly as long as the plaintext.
//! When the plaintext does not end on a 16-byte boundary, the last partial
//! block gets special treatment, described in `references/zed.md` ("STREAM"
//! section):
//!
//! - the second-to-last ciphertext block is encrypted with AES-ECB (block
//!   encryption only, no XOR with the IV),
//! - the result is XORed with the partial block, truncated to its length.
//!
//! If the whole ciphertext is shorter than one block, the IV stands in for
//! the second-to-last block.
//!
//! The mask only depends on already-encrypted data, so **encryption and
//! decryption are the same operation on that last block**: only the CBC part
//! changes direction.

use crate::crypto::block::{cbc_decrypt, cbc_encrypt, ecb_encrypt_block};
use crate::error::Result;

pub const BLOCK: usize = 16;

/// Size of the chunks a file's content is split into.
pub const CHUNK: usize = 512;

/// Decrypts in AES-CBC with the "STREAM" end-of-stream handler.
pub fn decrypt(key: &[u8], iv: &[u8; BLOCK], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let full_len = ciphertext.len() - ciphertext.len() % BLOCK;
    let (full, tail) = ciphertext.split_at(full_len);

    let mut out = if full.is_empty() {
        Vec::new()
    } else {
        cbc_decrypt(key, iv, full)?
    };

    if !tail.is_empty() {
        // The mask derives from the second-to-last **ciphertext** block, hence
        // from the same block in both directions.
        let prev: &[u8] = if full.is_empty() {
            &iv[..]
        } else {
            &full[full.len() - BLOCK..]
        };
        let mask = ecb_encrypt_block(key, prev)?;
        out.extend(tail.iter().zip(mask.iter()).map(|(c, m)| c ^ m));
    }

    Ok(out)
}

/// Encrypts in AES-CBC with the "STREAM" end-of-stream handler.
pub fn encrypt(key: &[u8], iv: &[u8; BLOCK], plaintext: &[u8]) -> Result<Vec<u8>> {
    let full_len = plaintext.len() - plaintext.len() % BLOCK;
    let (full, tail) = plaintext.split_at(full_len);

    let mut out = if full.is_empty() {
        Vec::new()
    } else {
        cbc_encrypt(key, iv, full)?
    };

    if !tail.is_empty() {
        // Here `out` already holds the ciphertext: its last block is the
        // reference, not the plaintext's.
        let prev: Vec<u8> = if out.is_empty() {
            iv.to_vec()
        } else {
            out[out.len() - BLOCK..].to_vec()
        };
        let mask = ecb_encrypt_block(key, &prev)?;
        out.extend(tail.iter().zip(mask.iter()).map(|(p, m)| p ^ m));
    }

    Ok(out)
}

/// IV of chunk `n` of a file stream.
///
/// Each 512-byte chunk is encrypted independently, with a derived IV:
/// `AES-ECB(key, initial_IV XOR (n as uint64le, then 8 zero bytes))`.
///
/// Described in the 2017 specification ("Decrypting files") and validated
/// by the test vector of `zedie.py`.
pub fn chunk_iv(key: &[u8], initial_iv: &[u8; BLOCK], chunk_no: u64) -> Result<[u8; BLOCK]> {
    let mut block = *initial_iv;
    for (b, n) in block.iter_mut().zip(chunk_no.to_le_bytes()) {
        *b ^= n;
    }
    ecb_encrypt_block(key, &block)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iv16(h: &str) -> [u8; 16] {
        hex::decode(h)
            .expect("test hex")
            .try_into()
            .expect("16 bytes")
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// `zedie.py`, `TestDecipher.test_stream`: ciphertext shorter
    /// than one block, so the IV stands in for the second-to-last block.
    #[test]
    fn stream_ciphertext_shorter_than_a_block() {
        let key = hex::decode("4a85bda3df4df0ea3090cc21618901ee").unwrap();
        let iv = iv16("f266ef5a855d0494b6c9a9a8325a4415");
        let ct = hex::decode("6905386c749b7fc088ca40b0419a").unwrap();
        let pt = decrypt(&key, &iv, &ct).expect("STREAM decryption");
        assert_eq!(pt, utf16("abc.txt"));
        assert_eq!(pt.len(), ct.len(), "no padding: size preserved");
    }

    /// `zedie.py`, `TestDecipher.test_cbc_stream`: one full block,
    /// which reduces to plain CBC. 256-bit key.
    #[test]
    fn stream_full_block_is_plain_cbc() {
        let key = hex::decode("ce83292f314528c057a85e15c8f1acf06cf188ba9c73c207e4c86f1abd26242a")
            .unwrap();
        let iv = iv16("6bcd5042d9a0298a4086e9a2e9363271");
        let ct = hex::decode("d1a6043db29fc231e732b0be54b4dba2").unwrap();
        let pt = decrypt(&key, &iv, &ct).expect("STREAM decryption");
        assert_eq!(pt, utf16("1309.txt"));
    }

    /// `zedie.py`, `TestFileDecipher.test_IV`: IV of chunk no. 2.
    #[test]
    fn chunk_iv_zedie_vector() {
        let key = hex::decode("dc30c294eb879cc505961f042ca790d4").unwrap();
        let initial = iv16("696eb7b48347ade4b3d7a0812bc695ea");
        let iv = chunk_iv(&key, &initial, 2).expect("IV derivation");
        assert_eq!(hex::encode(iv), "5b47eacddf0fc1361b19482981e9e9d3");
    }

    #[test]
    fn stream_round_trip_all_lengths() {
        let key = [9u8; 16];
        let iv = [5u8; 16];
        for len in 1..70 {
            let pt: Vec<u8> = (0..len).map(|i| (i * 17 % 253) as u8).collect();
            let ct = encrypt(&key, &iv, &pt).expect("encryption");
            assert_eq!(ct.len(), pt.len(), "size preserved for {len}");
            assert_eq!(decrypt(&key, &iv, &ct).unwrap(), pt, "round trip for {len}");
        }
    }

    /// Re-encrypting a real vector must give back the original ciphertext.
    #[test]
    fn stream_reencrypts_the_zedie_vector() {
        let key = hex::decode("4a85bda3df4df0ea3090cc21618901ee").unwrap();
        let iv = iv16("f266ef5a855d0494b6c9a9a8325a4415");
        let ct = hex::decode("6905386c749b7fc088ca40b0419a").unwrap();
        let pt = decrypt(&key, &iv, &ct).unwrap();
        assert_eq!(
            hex::encode(encrypt(&key, &iv, &pt).unwrap()),
            hex::encode(&ct)
        );
    }

    #[test]
    fn invalid_key_size_rejected() {
        assert!(decrypt(&[0u8; 7], &[0u8; 16], &[0u8; 16]).is_err());
    }
}
