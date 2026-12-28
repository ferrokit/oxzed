//! Password key derivation: PKCS#12 (RFC 7292 appendix B), and PBKDF2.
//!
//! The PKCS#12 method is **not** PKCS#5/PBKDF2: it is incompatible and does
//! not use HMAC. The format specification stresses this point. The 2026
//! client moved to PBKDF2, [`pbkdf2_hmac_sha512`]; [`password_keys`] hides
//! the difference from the callers.
//!
//! Three values are derived from the same password, with different
//! identifiers: the key (ID 1), the IV (ID 2) and the password verifier
//! (ID 3).

use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::Derivation;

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
///
/// [`Derivation::Pbkdf2Sha512`] is the exception on both counts: the password
/// goes in as UTF-8, and PBKDF2 has no identifier, so `purpose` is ignored and
/// the first `size` bytes of the output come back. What distinguishes the
/// verifier from the key is the salt, and the IV follows the key in the same
/// output: see [`password_keys`].
pub fn derive(
    hashfunc: Derivation,
    password: &str,
    purpose: Purpose,
    size: usize,
    salt: &[u8],
    iterations: u32,
) -> Zeroizing<Vec<u8>> {
    if hashfunc == Derivation::Pbkdf2Sha512 {
        return derive_raw(
            hashfunc,
            password.as_bytes(),
            purpose,
            size,
            salt,
            iterations,
        );
    }
    let secret: Zeroizing<Vec<u8>> = Zeroizing::new(
        password
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_be_bytes)
            .collect(),
    );
    derive_raw(hashfunc, &secret, purpose, size, salt, iterations)
}

/// Same derivation, taking the secret **already encoded**.
///
/// RFC 7292 defines the input as a password in UTF-16BE, which [`derive()`]
/// takes care of. This variant exists because the derivation can also be fed
/// binary key material, for which no such encoding applies: a MAC keyed by
/// this derivation does not necessarily start from a password. Used by
/// `research/seal_search.rs`.
#[must_use]
pub fn derive_raw(
    hashfunc: Derivation,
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
        Derivation::Pkcs12Sha1 => derive_with::<Sha1>(secret, purpose, size, salt, iterations, 64),
        Derivation::Pkcs12Sha256 => {
            derive_with::<Sha256>(secret, purpose, size, salt, iterations, 64)
        }
        Derivation::Pbkdf2Sha512 => pbkdf2_hmac_sha512(secret, salt, iterations, size),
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
    // `p` is the secret repeated: wiped like the secret itself.
    let s = fill_to_multiple(salt, v);
    let p = Zeroizing::new(fill_to_multiple(secret, v));

    let mut i_buf = Zeroizing::new([s.as_slice(), p.as_slice()].concat());
    let mut out: Vec<u8> = Vec::with_capacity(size.div_ceil(u) * u);
    let mut hasher = H::default();
    // A is key material: one buffer, written in place and wiped at the end.
    let mut a = sha2::digest::Output::<H>::default();

    while out.len() < size {
        // A = H^iterations(D || I)
        Digest::update(&mut hasher, &d);
        Digest::update(&mut hasher, i_buf.as_slice());
        Digest::finalize_into_reset(&mut hasher, &mut a);
        for _ in 1..iterations {
            Digest::update(&mut hasher, &a);
            Digest::finalize_into_reset(&mut hasher, &mut a);
        }
        out.extend_from_slice(&a);

        if out.len() >= size {
            break;
        }

        // B: A repeated up to one block.
        let b = Zeroizing::new(fill_to_multiple(&a, v));
        // I_j <- I_j + B + 1, in v-byte blocks, modulo 2^(8v) arithmetic.
        for block in i_buf.chunks_mut(v) {
            add_in_place(block, &b[..v]);
        }
    }
    a.as_mut_slice().zeroize();

    out.truncate(size);
    Zeroizing::new(out)
}

/// What a password yields for one access entry.
#[allow(missing_debug_implementations)] // holds key material
pub struct PasswordKeys {
    /// Compared with `pba_checksum`.
    pub verifier: Zeroizing<Vec<u8>>,
    /// Key decrypting the archive key, `key_len` bytes.
    pub key: Zeroizing<Vec<u8>>,
    /// IV used with that key.
    pub iv: [u8; 16],
}

/// Derives the verifier, then the key and IV protecting the archive key.
///
/// The two derivations lay their output out differently:
///
/// | | verifier | key | IV |
/// |---|---|---|---|
/// | PKCS#12 | ID 3, `pba_salt` | ID 1, `pbe_salt`, 32 bytes truncated to `key_len` | ID 2, `pbe_salt` |
/// | PBKDF2 | `pba_salt`, first bytes | `pbe_salt`, first `key_len` bytes | the 16 bytes after the key |
///
/// The PBKDF2 row was read off an AES-128 archive written by ZED! FREE
/// 2026.3.6: of every 16-byte window of the output, only the one at offset 16
/// decrypts an archive key that in turn decrypts the file names. That the IV
/// follows the key, rather than sitting at offset 16 whatever the key size, is
/// the natural reading and what the same client accepts in AES-256.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn password_keys(
    hashfunc: Derivation,
    password: &str,
    key_len: usize,
    verifier_len: usize,
    pbe_salt: &[u8],
    pbe_iter: u32,
    pba_salt: &[u8],
    pba_iter: u32,
) -> PasswordKeys {
    let verifier = derive(
        hashfunc,
        password,
        Purpose::Mac,
        verifier_len,
        pba_salt,
        pba_iter,
    );
    let mut iv = [0u8; 16];
    let key = if hashfunc == Derivation::Pbkdf2Sha512 {
        let out = derive(
            hashfunc,
            password,
            Purpose::Key,
            key_len + 16,
            pbe_salt,
            pbe_iter,
        );
        iv.copy_from_slice(&out[key_len..]);
        Zeroizing::new(out[..key_len].to_vec())
    } else {
        iv.copy_from_slice(&derive(
            hashfunc,
            password,
            Purpose::Iv,
            16,
            pbe_salt,
            pbe_iter,
        ));
        let mut key = derive(hashfunc, password, Purpose::Key, 32, pbe_salt, pbe_iter);
        key.truncate(key_len);
        key
    };
    PasswordKeys { verifier, key, iv }
}

/// PBKDF2 (RFC 8018) with HMAC-SHA-512.
///
/// The derivation behind `pkcs12_hashfunc` = 43, which ZED! FREE 2026.3.6
/// writes in place of the PKCS#12 one. `secret` is the password in **UTF-8**,
/// with no terminator.
///
/// Written here like [`crate::crypto::mac`], and for the same reason. The two
/// HMAC pads are hashed once and cloned for each iteration, which is what
/// makes 200,000 of them bearable.
#[must_use]
pub fn pbkdf2_hmac_sha512(
    secret: &[u8],
    salt: &[u8],
    iterations: u32,
    size: usize,
) -> Zeroizing<Vec<u8>> {
    const BLOCK: usize = 128;
    const OUT: usize = 64;

    let mut k = Zeroizing::new([0u8; BLOCK]);
    if secret.len() > BLOCK {
        k[..OUT].copy_from_slice(&Sha512::digest(secret));
    } else {
        k[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad = Zeroizing::new([0x36u8; BLOCK]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha512::new();
    Digest::update(&mut inner, ipad.as_slice());
    let mut outer = Sha512::new();
    Digest::update(&mut outer, opad.as_slice());

    let hmac = |parts: &[&[u8]]| {
        let mut h = inner.clone();
        for part in parts {
            Digest::update(&mut h, part);
        }
        let digest = h.finalize();
        let mut h = outer.clone();
        Digest::update(&mut h, digest);
        h.finalize()
    };

    let mut out = Zeroizing::new(Vec::with_capacity(size.div_ceil(OUT) * OUT));
    let mut block_no = 1u32;
    while out.len() < size {
        let mut u = hmac(&[salt, &block_no.to_be_bytes()]);
        let mut t = Zeroizing::new([0u8; OUT]);
        t.copy_from_slice(&u);
        for _ in 1..iterations {
            u = hmac(&[&u]);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        out.extend_from_slice(t.as_slice());
        block_no += 1;
    }
    out.truncate(size);
    out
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
                Derivation::Pkcs12Sha1,
                "123456",
                "d0ee7a995bf3022e",
                "98a431f7e9eda53f",
            ),
            (
                Derivation::Pkcs12Sha256,
                "123456",
                "4257726a5e963702",
                "e7e369a7819ce1a7",
            ),
            (
                Derivation::Pkcs12Sha256,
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

    /// PBKDF2-HMAC-SHA-512 against the usual published vectors ("password",
    /// "salt"), then against a verifier written by ZED! FREE 2026.3.6.
    #[test]
    fn pbkdf2_sha512_vectors() {
        let one = pbkdf2_hmac_sha512(b"password", b"salt", 1, 64);
        assert_eq!(
            hex::encode(&*one),
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252\
             c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
        );
        let two = pbkdf2_hmac_sha512(b"password", b"salt", 2, 64);
        assert_eq!(
            hex::encode(&*two),
            "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c\
             f76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e"
        );
        // More than one output block, and a key longer than the hash block.
        let long = pbkdf2_hmac_sha512(&[0x61; 200], b"salt", 3, 100);
        assert_eq!(long.len(), 100);
        assert_eq!(
            &long[..64],
            &*pbkdf2_hmac_sha512(&Sha512::digest([0x61; 200]), b"salt", 3, 64),
            "a long key is replaced by its hash"
        );

        let salt = hex::decode("59d252ec007eddb5").unwrap();
        let verifier = derive(
            Derivation::Pbkdf2Sha512,
            "ChangeMe!",
            Purpose::Mac,
            8,
            &salt,
            200_000,
        );
        assert_eq!(hex::encode(&*verifier), "36b19899767ab7ac");
    }

    /// The IV follows the key in the PBKDF2 output, wherever the key ends.
    #[test]
    fn pbkdf2_key_then_iv() {
        let salt = [7u8; 8];
        let out = pbkdf2_hmac_sha512(b"pw", &salt, 50, 48);
        for key_len in [16, 32] {
            let k = password_keys(
                Derivation::Pbkdf2Sha512,
                "pw",
                key_len,
                8,
                &salt,
                50,
                &salt,
                50,
            );
            assert_eq!(&*k.key, &out[..key_len]);
            assert_eq!(k.iv, out[key_len..key_len + 16]);
            assert_eq!(&*k.verifier, &out[..8], "same salt and count here");
        }
    }

    #[test]
    fn sha1_key_and_iv_vectors() {
        let salt = hex::decode("a9e8a85292a5a67d").unwrap();
        let iv = derive(
            Derivation::Pkcs12Sha1,
            "123456",
            Purpose::Iv,
            16,
            &salt,
            100_000,
        );
        assert_eq!(hex::encode(&*iv), "1e5101ebda3e528994456e29ec2d0682");

        let key = derive(
            Derivation::Pkcs12Sha1,
            "123456",
            Purpose::Key,
            32,
            &salt,
            100_000,
        );
        assert_eq!(
            hex::encode(&*key),
            "abf33b17d000bef9b0211159858bd8ad6665651c439a36cb23d12f697fb038e6"
        );
    }

    #[test]
    fn sha256_key_and_iv_vectors() {
        let salt = hex::decode("3d594d2e8c35d0a7").unwrap();
        let iv = derive(
            Derivation::Pkcs12Sha256,
            "123456",
            Purpose::Iv,
            16,
            &salt,
            100_000,
        );
        assert_eq!(hex::encode(&*iv), "2d8958c9f356abb359515907105bedbe");

        let key = derive(
            Derivation::Pkcs12Sha256,
            "123456",
            Purpose::Key,
            32,
            &salt,
            100_000,
        );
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
