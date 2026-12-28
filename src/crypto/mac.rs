//! HMAC-SHA-256 (RFC 2104), the keyed half of the `_seals` digests.
//!
//! Written here rather than pulled from a crate: the construction is a dozen
//! lines, it is checked below against the RFC 4231 vectors, and the project
//! keeps its dependency list short. HMAC-SHA-256 is the format's own primitive,
//! not an assumption: the SSTIC 2024 paper names it for the seals (its figure
//! 11), and `tests/seals.rs` reproduces with it, byte for byte, the seals the
//! official client writes.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Block size of the SHA-256 compression function.
const BLOCK: usize = 64;

/// HMAC-SHA-256 of `msg` under `key`.
///
/// The key is wiped from the intermediate pads on return: it is the archive's
/// secondary key, a secret.
#[must_use]
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    inner.update(msg);
    let inner = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner);

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4231 test vectors for HMAC-SHA-256.
    #[test]
    fn rfc4231_vectors() {
        // Keys are built rather than spelled out in hexadecimal: the long ones
        // have a size that matters (131 bytes crosses the block), and a hand
        // written literal gets that wrong silently.
        let cases: [(Vec<u8>, &[u8], &str); 5] = [
            // Case 1: 20-byte key.
            (
                vec![0x0b; 20],
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            // Case 2: key shorter than the block.
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            // Case 4: 25-byte key, 50-byte message.
            (
                (1..=25).collect(),
                &[0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            // Case 6: 131-byte key, **longer than the block**: the branch
            // that hashes the key first.
            (
                vec![0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            // Empty key and empty message: the degenerate case the seal search
            // space exercises.
            (
                Vec::new(),
                b"",
                "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad",
            ),
        ];

        for (key, msg, expected) in cases {
            assert_eq!(
                hex::encode(hmac_sha256(&key, msg)),
                expected,
                "{}-byte key",
                key.len()
            );
        }
    }
}
