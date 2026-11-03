//! PKCS#12 key derivation, RFC 7292 appendix B.
//!
//! Three values are derived from the same password, with different
//! identifiers: the key (ID 1), the IV (ID 2) and the password verifier
//! (ID 3).

use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::HashFunc;

/// Diversification identifier (the RFC's `ID` field).
#[derive(Debug, Clone, Copy)]
pub enum Purpose {
    /// ID 1, key decrypting the archive key.
    Key = 1,
    /// ID 2, initialisation vector.
    Iv = 2,
    /// ID 3, verifier, compared with `pba_checksum`.
    Mac = 3,
}

/// Derives `size` bytes from the password.
///
/// The password is encoded in **UTF-16BE** with a trailing NUL character, as
/// the RFC requires, not in UTF-16LE like the rest of the format, which is a
/// classic source of mistakes.
pub fn derive(
    hashfunc: HashFunc,
    password: &str,
    purpose: Purpose,
    size: usize,
    salt: &[u8],
    iterations: u32,
) -> Zeroizing<Vec<u8>> {
    let mut secret: Vec<u8> = password
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_be_bytes)
        .collect();
    let out = derive_raw(hashfunc, &secret, purpose, size, salt, iterations);
    secret.zeroize();
    out
}

/// Same derivation, taking the secret **already encoded**.
///
/// RFC 7292 defines the input as a password in UTF-16BE, which [`derive()`]
/// takes care of. This variant exists because the derivation can also be fed
/// binary key material, for which no such encoding applies: a MAC keyed by
/// this derivation does not necessarily start from a password. Used by
/// `examples/seal_search.rs`.
pub fn derive_raw(
    hashfunc: HashFunc,
    secret: &[u8],
    purpose: Purpose,
    size: usize,
    salt: &[u8],
    iterations: u32,
) -> Zeroizing<Vec<u8>> {
    // Block size of the compression function: 64 bytes for SHA-1 as for
    // SHA-256. Passed explicitly rather than through a trait, so as not to
    // depend on the internal layout of `digest`.
    match hashfunc {
        HashFunc::Sha1 => derive_with::<Sha1>(secret, purpose, size, salt, iterations, 64),
        HashFunc::Sha256 => derive_with::<Sha256>(secret, purpose, size, salt, iterations, 64),
    }
}

fn derive_with<H>(
    secret: &[u8],
    purpose: Purpose,
    size: usize,
    salt: &[u8],
    iterations: u32,
    v: usize,
) -> Zeroizing<Vec<u8>>
where
    H: Digest + sha2::digest::FixedOutputReset + Default,
{
    let u = <H as Digest>::output_size();

    // D: the identifier repeated over one block.
    let d = vec![purpose as u8; v];
    // S and P: salt and secret repeated up to a multiple of v.
    let s = fill_to_multiple(salt, v);
    let p = fill_to_multiple(secret, v);

    let mut i_buf = Zeroizing::new([s, p].concat());
    let mut out: Vec<u8> = Vec::with_capacity(size.div_ceil(u) * u);
    let mut hasher = H::default();

    while out.len() < size {
        // A = H^iterations(D || I)
        Digest::update(&mut hasher, &d);
        Digest::update(&mut hasher, i_buf.as_slice());
        let mut a = hasher.finalize_reset();
        for _ in 1..iterations {
            Digest::update(&mut hasher, &a);
            a = hasher.finalize_reset();
        }
        out.extend_from_slice(&a);

        if out.len() >= size {
            break;
        }

        // B: A repeated up to one block.
        let b = fill_to_multiple(&a, v);
        // I_j <- I_j + B + 1, in v-byte blocks, modulo 2^(8v) arithmetic.
        for block in i_buf.chunks_mut(v) {
            add_in_place(block, &b[..v]);
        }
    }

    out.truncate(size);
    Zeroizing::new(out)
}

/// Repeats `src` until it fills a whole multiple of `v` bytes.
///
/// An empty `src` would loop forever: a zero block is returned instead, which
/// matches the expected behaviour for an empty salt.
fn fill_to_multiple(src: &[u8], v: usize) -> Vec<u8> {
    if src.is_empty() {
        return vec![0u8; v];
    }
    let len = src.len().div_ceil(v) * v;
    src.iter().copied().cycle().take(len).collect()
}

/// `dst = (dst + src + 1) mod 2^(8 * dst.len())`, big-endian.
fn add_in_place(dst: &mut [u8], src: &[u8]) {
    let mut carry = 1u16;
    for i in (0..dst.len()).rev() {
        let sum = u16::from(dst[i]) + u16::from(src[i]) + carry;
        dst[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Password verification (PBA) vectors, taken from `zedie.py`
    /// (`TestPkcs12b.test_pba`).
    ///
    /// The last password is 36 characters long, i.e. 74 bytes in UTF-16BE with
    /// the trailing NUL: it therefore overflows the block size and exercises
    /// the repetition of `P`.
    #[test]
    fn pba_vectors() {
        let cases = [
            (
                HashFunc::Sha1,
                "123456",
                "d0ee7a995bf3022e",
                "98a431f7e9eda53f",
            ),
            (
                HashFunc::Sha256,
                "123456",
                "4257726a5e963702",
                "e7e369a7819ce1a7",
            ),
            (
                HashFunc::Sha256,
                "1234567890azertyuiopqsdfghjklmwxcvbn",
                "950aeef1009a494f",
                "a3a3a997b89b212a",
            ),
        ];
        for (hash, pw, salt, expected) in cases {
            let got = derive(
                hash,
                pw,
                Purpose::Mac,
                8,
                &hex::decode(salt).unwrap(),
                200_000,
            );
            assert_eq!(
                hex::encode(&*got),
                expected,
                "{} / salt {salt}",
                hash.label()
            );
        }
    }

    #[test]
    fn sha1_key_and_iv_vectors() {
        let salt = hex::decode("a9e8a85292a5a67d").unwrap();
        let iv = derive(HashFunc::Sha1, "123456", Purpose::Iv, 16, &salt, 100_000);
        assert_eq!(hex::encode(&*iv), "1e5101ebda3e528994456e29ec2d0682");

        let key = derive(HashFunc::Sha1, "123456", Purpose::Key, 32, &salt, 100_000);
        assert_eq!(
            hex::encode(&*key),
            "abf33b17d000bef9b0211159858bd8ad6665651c439a36cb23d12f697fb038e6"
        );
    }

    #[test]
    fn sha256_key_and_iv_vectors() {
        let salt = hex::decode("3d594d2e8c35d0a7").unwrap();
        let iv = derive(HashFunc::Sha256, "123456", Purpose::Iv, 16, &salt, 100_000);
        assert_eq!(hex::encode(&*iv), "2d8958c9f356abb359515907105bedbe");

        let key = derive(HashFunc::Sha256, "123456", Purpose::Key, 32, &salt, 100_000);
        assert_eq!(
            hex::encode(&*key),
            "64cc5dc03d9ea5c4df51bb256dbac7a6a94cd0631df421dc1c4dd1a396bc3317"
        );
    }

    #[test]
    fn addition_with_carry() {
        let mut d = [0xff, 0xff];
        add_in_place(&mut d, &[0x00, 0x00]);
        assert_eq!(d, [0x00, 0x00], "overflow modulo 2^16");
    }
}
