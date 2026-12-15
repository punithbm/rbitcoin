//! P-521 Schnorr verification for surge-pqnet (not a BIP, our own encoding).
//!
//! BIP340 carried over to NIST P-521 as written, with SHA-512 in place of
//! SHA-256:
//!
//! - public key: 66-byte x coordinate, the point with even y;
//! - signature: `r ‖ s`, 66 bytes each, `r` the x coordinate of `R`;
//! - challenge: `e = int(tagged_hash("P521Schnorr/challenge", r ‖ P ‖ m)) mod n`
//!   where `tagged_hash(t, x) = SHA512(SHA512(t) ‖ SHA512(t) ‖ x)`;
//! - valid when `R = s·G − e·P` is not infinity, has even y and `x(R) = r`.
//!
//! The Core P2MR proposal names P-521 but has not fixed an encoding. This one
//! keeps BIP340's x-only keys so a threshold signer that already signs BIP340
//! needs only the curve and the challenge hash changed.

use bitcoin_hashes::{sha512, Hash, HashEngine};
use p521::elliptic_curve::group::Group;
use p521::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p521::elliptic_curve::PrimeField;
use p521::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar};

/// Bytes of a field element, a scalar and an x-only public key.
pub const ELEMENT_SIZE: usize = 66;
/// Bytes of a signature, without the hash type.
pub const SIGNATURE_SIZE: usize = 2 * ELEMENT_SIZE;

const CHALLENGE_TAG: &[u8] = b"P521Schnorr/challenge";

/// Why a signature fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    PubkeySize,
    PubkeyNotOnCurve,
    SignatureSize,
    RNotOnCurve,
    SOutOfRange,
    Mismatch,
}

/// `SHA512(SHA512(tag) ‖ SHA512(tag) ‖ parts…)`.
pub fn tagged_hash(tag: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let t = sha512::Hash::hash(tag);
    let mut eng = sha512::Hash::engine();
    eng.input(t.as_byte_array());
    eng.input(t.as_byte_array());
    for p in parts {
        eng.input(p);
    }
    sha512::Hash::from_engine(eng).to_byte_array()
}

/// The point with x coordinate `x` and even y, if there is one.
pub fn lift_x(x: &[u8]) -> Option<AffinePoint> {
    if x.len() != ELEMENT_SIZE {
        return None;
    }
    let mut sec1 = [0u8; ELEMENT_SIZE + 1];
    sec1[0] = 0x02;
    sec1[1..].copy_from_slice(x);
    let ep = EncodedPoint::from_bytes(sec1).ok()?;
    Option::from(AffinePoint::from_encoded_point(&ep))
}

/// The challenge scalar. A 512-bit hash is below n (about 2^521), so `mod n`
/// leaves it unchanged.
pub fn challenge(r: &[u8], pubkey: &[u8], msg: &[u8]) -> Scalar {
    let h = tagged_hash(CHALLENGE_TAG, &[r, pubkey, msg]);
    let mut be = [0u8; ELEMENT_SIZE];
    be[ELEMENT_SIZE - 64..].copy_from_slice(&h);
    Option::from(Scalar::from_repr(FieldBytes::clone_from_slice(&be)))
        .expect("a 512-bit value is below the P-521 group order")
}

/// Verify `sig` (132 bytes) on the 32-byte or longer message `msg` under the
/// 66-byte x-only `pubkey`.
pub fn verify(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    if pubkey.len() != ELEMENT_SIZE {
        return Err(Error::PubkeySize);
    }
    if sig.len() != SIGNATURE_SIZE {
        return Err(Error::SignatureSize);
    }
    let p = lift_x(pubkey).ok_or(Error::PubkeyNotOnCurve)?;
    let (r, s) = sig.split_at(ELEMENT_SIZE);
    // r must be a field element (< p); lift_x refuses one that is not.
    let r_point = lift_x(r);
    if r_point.is_none() {
        // x(R) of a valid signature is always on the curve; an r with no point
        // is not a field element or not an x coordinate.
        return Err(Error::RNotOnCurve);
    }
    let s: Option<Scalar> = Scalar::from_repr(FieldBytes::clone_from_slice(s)).into();
    let s = s.ok_or(Error::SOutOfRange)?;
    let e = challenge(r, pubkey, msg);
    let big_r = ProjectivePoint::GENERATOR * s - ProjectivePoint::from(p) * e;
    if bool::from(big_r.is_identity()) {
        return Err(Error::Mismatch);
    }
    let enc = big_r.to_affine().to_encoded_point(true);
    let bytes = enc.as_bytes();
    // 0x02: even y. Then the x coordinate.
    if bytes[0] != 0x02 || &bytes[1..] != r {
        return Err(Error::Mismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(sk: Scalar, msg: &[u8], k: Scalar) -> ([u8; 66], [u8; 132]) {
        let mut d = sk;
        let pk_aff = (ProjectivePoint::GENERATOR * d).to_affine();
        let enc = pk_aff.to_encoded_point(true);
        if enc.as_bytes()[0] == 0x03 {
            d = -d;
        }
        let mut pk = [0u8; 66];
        pk.copy_from_slice(&enc.as_bytes()[1..]);
        let mut k = k;
        let r_enc = (ProjectivePoint::GENERATOR * k)
            .to_affine()
            .to_encoded_point(true);
        if r_enc.as_bytes()[0] == 0x03 {
            k = -k;
        }
        let r = &r_enc.as_bytes()[1..];
        let e = challenge(r, &pk, msg);
        let s = k + e * d;
        let mut sig = [0u8; 132];
        sig[..66].copy_from_slice(r);
        sig[66..].copy_from_slice(&s.to_repr());
        (pk, sig)
    }

    #[test]
    fn sign_then_verify() {
        let msg = [7u8; 32];
        for i in 1u64..20 {
            let (pk, sig) = sign(Scalar::from(i * 7919), &msg, Scalar::from(i * 104729 + 3));
            assert_eq!(verify(&pk, &msg, &sig), Ok(()));
            let mut bad = sig;
            bad[131] ^= 1;
            assert_eq!(verify(&pk, &msg, &bad), Err(Error::Mismatch));
            assert_eq!(verify(&pk, &[8u8; 32], &sig), Err(Error::Mismatch));
        }
    }

    /// Signed by cb-mpc `schnorr_mp` (variant P521Schnorr) from a 3-of-4
    /// threshold key, by two different quorums: (x-only key, message, signature).
    const CBMPC_VECTORS: &[(&str, &str, &str)] = &[
        ("01e528b251517dbfd7469c98215e63260ed78e5cd66405e1c54010ee10466957deebb533b5fc53dcfc9f4c06a23b7f409e1018744f4964a7955d5db9dc5717e8f37f", "8bcf99cf9aa86d0fae38a68124313764cd7ae31d2a7c07f36da632cd67a7c8cf", "001ab86d656ceeaca5f43566c2d4cfac178026eb2335295f20310ecf04d6f7244014ca960885018a303eab99b578eab56a056d69883175b55d6cf0a190ec4542a4b40020431d747e190e98798b181ab07f2b626a58d25c77a399e5daf9aaae7cb3b22cacd8e0e6ca4e9422c7aa0edaaf6aab8e735956a048f9e2e6ae21e43fa3f653a67a"),
        ("01e528b251517dbfd7469c98215e63260ed78e5cd66405e1c54010ee10466957deebb533b5fc53dcfc9f4c06a23b7f409e1018744f4964a7955d5db9dc5717e8f37f", "8bcf99cf9aa86d0fae38a68124313764cd7ae31d2a7c07f36da632cd67a7c8cf", "019a7f0f96bf7bfdec4986e414ae4399e8f03d1f81b237a8e317bfb2efd7e02ff09ec4f831f9058d12987b2fe96a3c03d72e6a3f9569d28d1cdc6deb35463700bccb00fdd2404e4e7bfcb71158ee0530120a685a35e915614d3d66fff9aad2b667866576ad880bb54d704618523dcaa43279e770c050709efa08716da2de0365297556e2"),
    ];

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn cbmpc_threshold_vectors() {
        for (pk, msg, sig) in CBMPC_VECTORS {
            let (pk, msg, sig) = (unhex(pk), unhex(msg), unhex(sig));
            assert_eq!(verify(&pk, &msg, &sig), Ok(()));
            let mut bad = sig.clone();
            bad[0] ^= 1;
            assert!(verify(&pk, &msg, &bad).is_err());
        }
    }

    #[test]
    fn rejects_sizes_and_ranges() {
        let msg = [1u8; 32];
        let (pk, sig) = sign(Scalar::from(5u64), &msg, Scalar::from(11u64));
        assert_eq!(verify(&pk[..65], &msg, &sig), Err(Error::PubkeySize));
        assert_eq!(verify(&pk, &msg, &sig[..131]), Err(Error::SignatureSize));
        let mut s_high = sig;
        s_high[66..].fill(0xff);
        assert_eq!(verify(&pk, &msg, &s_high), Err(Error::SOutOfRange));
        let mut r_high = sig;
        r_high[..66].fill(0xff);
        assert_eq!(verify(&pk, &msg, &r_high), Err(Error::RNotOnCurve));
    }
}
