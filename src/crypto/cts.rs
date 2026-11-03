//! Ciphertext stealing, CBC-CS3 variant.
//!
//! This is the end-of-stream handler of the `AES-CBC-CTS` mode (code 104),
//! the one the 2025 client uses by default. It matches the CBC-CS3 variant of
//! the [NIST SP 800-38A addendum][nist].
//!
//! As with "STREAM", there is no padding: the ciphertext is exactly as long as
//! the plaintext. CTS requires **at least 17 bytes**; below that, the format
//! falls back to "STREAM", including for exactly 16 bytes.
//!
//! [nist]: http://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a-add.pdf

use crate::crypto::block::{cbc_decrypt, cbc_encrypt, ecb_decrypt_block, ecb_encrypt_block};
use crate::error::{Error, Result};

pub const BLOCK: usize = 16;

/// Size of the last partial block, in 1..=16.
fn tail_len(len: usize) -> usize {
    let full = (len - 1) / BLOCK; // number of full blocks before the last one
    len - full * BLOCK
}

fn too_short(len: usize) -> Error {
    Error::MalformedTlv(format!(
        "CTS requires at least 17 bytes, got {len} (the format falls back to STREAM below that)"
    ))
}

/// Decrypts in AES-CBC with ciphertext stealing.
pub fn decrypt(key: &[u8], iv: &[u8; BLOCK], c: &[u8]) -> Result<Vec<u8>> {
    if c.len() <= BLOCK {
        return Err(too_short(c.len()));
    }
    let d = tail_len(c.len());
    let split = c.len() - d - BLOCK;

    let (head, rest) = c.split_at(split); // preceding full blocks
    let (cn, cnx) = rest.split_at(BLOCK); // stolen block, then a tail of d bytes

    // The encrypted block `cn` hides the end of the plaintext: decrypting it
    // lets us rebuild the last full block.
    let dec_cn = ecb_decrypt_block(key, cn)?;
    let (z1, z2) = dec_cn.split_at(d);

    let mut body = Vec::with_capacity(split + BLOCK);
    body.extend_from_slice(head);
    body.extend_from_slice(cnx);
    body.extend_from_slice(z2);

    let mut out = cbc_decrypt(key, iv, &body)?;
    out.extend(z1.iter().zip(cnx).map(|(a, b)| a ^ b));
    Ok(out)
}

/// Encrypts in AES-CBC with ciphertext stealing.
pub fn encrypt(key: &[u8], iv: &[u8; BLOCK], p: &[u8]) -> Result<Vec<u8>> {
    if p.len() <= BLOCK {
        return Err(too_short(p.len()));
    }
    let d = tail_len(p.len());
    let split = p.len() - d;

    let (head, pnx) = p.split_at(split); // full blocks, then a tail of d bytes

    // `head` is an exact multiple of 16: plain CBC.
    let enc = cbc_encrypt(key, iv, head)?;
    let (c_head, last) = enc.split_at(split - BLOCK);
    let (cnx, z2) = last.split_at(d);

    // Z1 is the plaintext tail masked by the start of the last encrypted block.
    let z1: Vec<u8> = pnx.iter().zip(cnx).map(|(a, b)| a ^ b).collect();
    let mut z = Vec::with_capacity(BLOCK);
    z.extend_from_slice(&z1);
    z.extend_from_slice(z2);
    let cn = ecb_encrypt_block(key, &z)?;

    let mut out = Vec::with_capacity(p.len());
    out.extend_from_slice(c_head);
    out.extend_from_slice(&cn);
    out.extend_from_slice(cnx);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iv16(h: &str) -> [u8; 16] {
        hex::decode(h).unwrap().try_into().unwrap()
    }

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// `zedie.py`, `TestDecipher.test_cbc_cts`, "1.x blocks" case.
    #[test]
    fn cts_short_zedie_vector() {
        let key = hex::decode("dc30c294eb879cc505961f042ca790d4").unwrap();
        let iv = iv16("696eb7b48347ade4b3d7a0812bc695ea");
        let ct = hex::decode("3842bf4e19ccce83deaf9cdf763cdd713d7b").unwrap();
        let pt = decrypt(&key, &iv, &ct).expect("CTS decryption");
        assert_eq!(pt, utf16("empty.txt"));
    }

    /// Round trip: re-encrypting the plaintext must give back the original ciphertext.
    #[test]
    fn cts_round_trip_on_real_vector() {
        let key = hex::decode("dc30c294eb879cc505961f042ca790d4").unwrap();
        let iv = iv16("696eb7b48347ade4b3d7a0812bc695ea");
        let ct = hex::decode("3842bf4e19ccce83deaf9cdf763cdd713d7b").unwrap();
        let pt = decrypt(&key, &iv, &ct).unwrap();
        assert_eq!(
            hex::encode(encrypt(&key, &iv, &pt).unwrap()),
            hex::encode(&ct)
        );
    }

    #[test]
    fn cts_round_trip_all_lengths() {
        let key = [7u8; 16];
        let iv = [3u8; 16];
        for len in 17..80 {
            let pt: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let ct = encrypt(&key, &iv, &pt).expect("encryption");
            assert_eq!(ct.len(), pt.len(), "size preserved for {len}");
            assert_eq!(decrypt(&key, &iv, &ct).unwrap(), pt, "round trip for {len}");
        }
    }

    #[test]
    fn cts_rejects_too_short_inputs() {
        assert!(decrypt(&[0u8; 16], &[0u8; 16], &[0u8; 16]).is_err());
        assert!(encrypt(&[0u8; 16], &[0u8; 16], &[0u8; 9]).is_err());
    }
}
