//! Ed25519 signature generation and zero-inversion cofactored verification (RFC 8032).

use crate::curve::ExtendedPoint;
use crate::error::Result;
use crate::math::Scalar;
use sha2::{Digest, Sha512};

#[derive(Debug)]
pub struct Signature {
    pub r: ExtendedPoint,
    pub s: Scalar,
}

impl Signature {
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.r.encode());
        out[32..].copy_from_slice(&self.s.to_bytes_le());
        out
    }

    pub fn from_bytes(bytes: &[u8; 64]) -> Result<Self> {
        let r_bytes: [u8; 32] = bytes[..32].try_into().expect("32 bytes");
        let s_bytes: [u8; 32] = bytes[32..].try_into().expect("32 bytes");
        Ok(Self {
            r: ExtendedPoint::decode(&r_bytes)?,
            s: Scalar::from_bytes_le_strict(&s_bytes)?,
        })
    }
}

/// Verification equation semantics for Ed25519.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationPolicy {
    /// RFC 8032 strict equation: `[S]B + [-k]A - R == O`.
    Strict,
    /// Strict prime-order subgroup check on `A` (`!A.is_identity() && [l]A == O`) plus `[S]B + [-k]A - R == O`.
    StrictSubgroup,
    /// RFC 8032 cofactored equation: `[8]([S]B + [-k]A - R) == O`.
    Cofactored,
}

/// RFC 8032 Section 5.1.5 seed-based Ed25519 signing key with zeroization on drop.
pub struct SigningKey {
    scalar: Scalar,
    nonce_prefix: [u8; 32],
    public_key: ExtendedPoint,
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        // SAFETY: Overwrites secret scalar and nonce_prefix in-place before deallocation.
        unsafe {
            std::ptr::write_volatile(&mut self.scalar, Scalar::ZERO);
            std::ptr::write_volatile(&mut self.nonce_prefix, [0u8; 32]);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl SigningKey {
    /// Expands a 32-byte private seed per RFC 8032 Section 5.1.5.
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        let mut digest = Sha512::digest(seed);
        let mut scalar_bytes = [0u8; 32];
        scalar_bytes.copy_from_slice(&digest[..32]);
        let scalar = Scalar::from_bytes_clamped(&scalar_bytes);

        let mut nonce_prefix = [0u8; 32];
        nonce_prefix.copy_from_slice(&digest[32..64]);

        // Zeroize temporary secret-derived buffers.
        for b in digest
            .as_mut_slice()
            .iter_mut()
            .chain(scalar_bytes.iter_mut())
        {
            // SAFETY: Overwrites stack buffers before function return.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);

        let public_key = ExtendedPoint::scalar_mul_base(&scalar);
        Self {
            scalar,
            nonce_prefix,
            public_key,
        }
    }

    pub fn public_key(&self) -> ExtendedPoint {
        self.public_key
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.public_key.encode()
    }

    /// Deterministic RFC 8032 signature over `message`.
    pub fn sign(&self, message: &[u8]) -> Signature {
        let mut r_hasher = Sha512::new();
        r_hasher.update(self.nonce_prefix);
        r_hasher.update(message);
        let mut r_digest = r_hasher.finalize();
        let mut r_scalar = Scalar::from_bytes_le_mod_order(&r_digest);
        for b in r_digest.as_mut_slice() {
            // SAFETY: Overwrites temporary nonce hash output.
            unsafe { std::ptr::write_volatile(b, 0) };
        }

        let r_point = ExtendedPoint::scalar_mul_base(&r_scalar);
        let mut k_hasher = Sha512::new();
        k_hasher.update(r_point.encode());
        k_hasher.update(self.public_key.encode());
        k_hasher.update(message);
        let k = Scalar::from_bytes_le_mod_order(&k_hasher.finalize());

        let s = r_scalar.add(&k.mul(&self.scalar));
        // SAFETY: Overwrites temporary nonce scalar before return.
        unsafe { std::ptr::write_volatile(&mut r_scalar, Scalar::ZERO) };
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        Signature { r: r_point, s }
    }
}

pub trait SignatureScheme {
    fn verify(&self, public_key: &ExtendedPoint, message: &[u8], sig: &Signature) -> bool;
}

pub struct Ed25519Scheme {
    base: ExtendedPoint,
    policy: VerificationPolicy,
}

impl Default for Ed25519Scheme {
    fn default() -> Self {
        Self {
            base: ExtendedPoint::base_point(),
            policy: VerificationPolicy::Strict,
        }
    }
}

impl Ed25519Scheme {
    pub fn with_policy(policy: VerificationPolicy) -> Self {
        Self {
            base: ExtendedPoint::base_point(),
            policy,
        }
    }

    fn challenge(&self, r: &ExtendedPoint, pub_key: &ExtendedPoint, msg: &[u8]) -> Scalar {
        let mut hasher = Sha512::new();
        hasher.update(r.encode());
        hasher.update(pub_key.encode());
        hasher.update(msg);
        Scalar::from_bytes_le_mod_order(&hasher.finalize())
    }
}

impl SignatureScheme for Ed25519Scheme {
    /// Verifies signature under the configured `VerificationPolicy`.
    fn verify(&self, public_key: &ExtendedPoint, message: &[u8], sig: &Signature) -> bool {
        if self.policy == VerificationPolicy::StrictSubgroup && !public_key.is_in_prime_subgroup() {
            return false;
        }
        let k = self.challenge(&sig.r, public_key, message);
        let neg_k = k.neg();

        let diff = ExtendedPoint::double_scalar_mul(&sig.s, &self.base, &neg_k, public_key)
            .add(&sig.r.neg());

        match self.policy {
            VerificationPolicy::Strict | VerificationPolicy::StrictSubgroup => diff.is_identity(),
            VerificationPolicy::Cofactored => diff.double().double().double().is_identity(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CryptoError;
    use crate::math::subgroup_order;

    #[test]
    fn test_signature_serialization_and_errors() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let sig = sk.sign(b"hello");

        let bytes = sig.to_bytes();
        let parsed = Signature::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.r, sig.r);
        assert_eq!(parsed.s, sig.s);

        // Regression test: distinct seeds must produce distinct R commitments on the same message
        let sk_other = SigningKey::from_bytes(&[10u8; 32]);
        let sig_other = sk_other.sign(b"hello");
        assert_ne!(sig.r, sig_other.r);

        // Out-of-range scalar s >= l
        let mut bad_s = bytes;
        let raw_l = subgroup_order().to_bytes_le();
        bad_s[32..32 + raw_l.len()].copy_from_slice(&raw_l);
        assert!(matches!(
            Signature::from_bytes(&bad_s),
            Err(CryptoError::ScalarOutOfRange)
        ));
    }

    #[test]
    fn test_rfc8032_official_vectors_and_policies() {
        let strict = Ed25519Scheme::default();
        let cofactored = Ed25519Scheme::with_policy(VerificationPolicy::Cofactored);

        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let seed1: [u8; 32] =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap();
        let expected_pk1 = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let expected_sig1 = concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        let sk1 = SigningKey::from_bytes(&seed1);
        assert_eq!(hex::encode(sk1.verifying_key_bytes()), expected_pk1);
        let sig1 = sk1.sign(b"");
        assert_eq!(hex::encode(sig1.to_bytes()), expected_sig1);
        assert!(strict.verify(&sk1.public_key(), b"", &sig1));
        assert!(cofactored.verify(&sk1.public_key(), b"", &sig1));
        assert!(!strict.verify(&sk1.public_key(), b"x", &sig1));

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        let seed2: [u8; 32] =
            hex::decode("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
                .unwrap()
                .try_into()
                .unwrap();
        let expected_pk2 = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
        let expected_sig2 = concat!(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        );
        let sk2 = SigningKey::from_bytes(&seed2);
        assert_eq!(hex::encode(sk2.verifying_key_bytes()), expected_pk2);
        let sig2 = sk2.sign(&[0x72]);
        assert_eq!(hex::encode(sig2.to_bytes()), expected_sig2);
        assert!(strict.verify(&sk2.public_key(), &[0x72], &sig2));

        // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
        let seed3: [u8; 32] =
            hex::decode("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
                .unwrap()
                .try_into()
                .unwrap();
        let expected_pk3 = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
        let expected_sig3 = concat!(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac",
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        );
        let sk3 = SigningKey::from_bytes(&seed3);
        assert_eq!(hex::encode(sk3.verifying_key_bytes()), expected_pk3);
        let sig3 = sk3.sign(&[0xaf, 0x82]);
        assert_eq!(hex::encode(sig3.to_bytes()), expected_sig3);
        assert!(strict.verify(&sk3.public_key(), &[0xaf, 0x82], &sig3));

        // StrictSubgroup policy: accept prime-subgroup key, reject identity, order-2, and mixed-torsion keys
        let strict_sub = Ed25519Scheme::with_policy(VerificationPolicy::StrictSubgroup);
        assert!(strict_sub.verify(&sk3.public_key(), &[0xaf, 0x82], &sig3));

        let mut order2_bytes = [0xffu8; 32];
        order2_bytes[0] = 0xec; // y = p - 1 = -1, x = 0 -> order 2
        order2_bytes[31] = 0x7f;
        let order2 = ExtendedPoint::decode(&order2_bytes).unwrap();
        assert!(order2.is_small_order());
        assert!(!order2.is_in_prime_subgroup());

        let mixed_torsion = sk3.public_key().add(&order2);
        assert!(!mixed_torsion.is_in_prime_subgroup());
        assert!(!strict_sub.verify(&ExtendedPoint::IDENTITY, b"", &sig1));
        assert!(!strict_sub.verify(&order2, b"", &sig1));
        assert!(!strict_sub.verify(&mixed_torsion, &[0xaf, 0x82], &sig3));
    }
}
