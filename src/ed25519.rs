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

pub trait SignatureScheme {
    fn public_key(&self, secret: &Scalar) -> ExtendedPoint;
    fn sign(&self, secret: &Scalar, nonce_prefix: &[u8], message: &[u8]) -> Signature;
    fn verify(&self, public_key: &ExtendedPoint, message: &[u8], sig: &Signature) -> bool;
}

pub struct Ed25519Scheme {
    base: ExtendedPoint,
}

impl Default for Ed25519Scheme {
    fn default() -> Self {
        Self {
            base: ExtendedPoint::base_point(),
        }
    }
}

impl Ed25519Scheme {
    fn challenge(&self, r: &ExtendedPoint, pub_key: &ExtendedPoint, msg: &[u8]) -> Scalar {
        let mut hasher = Sha512::new();
        hasher.update(r.encode());
        hasher.update(pub_key.encode());
        hasher.update(msg);
        Scalar::from_bytes_le_mod_order(&hasher.finalize())
    }
}

impl SignatureScheme for Ed25519Scheme {
    fn public_key(&self, secret: &Scalar) -> ExtendedPoint {
        self.base.scalar_mul(secret)
    }

    fn sign(&self, secret: &Scalar, nonce_prefix: &[u8], message: &[u8]) -> Signature {
        let pub_key = self.public_key(secret);

        let mut r_hasher = Sha512::new();
        r_hasher.update(nonce_prefix);
        r_hasher.update(message);
        let r_scalar = Scalar::from_bytes_le_mod_order(&r_hasher.finalize());

        let r_point = self.base.scalar_mul(&r_scalar);
        let k = self.challenge(&r_point, &pub_key, message);
        let s = r_scalar.add(&k.mul(secret));

        Signature { r: r_point, s }
    }

    /// Zero-inversion cofactored verification: `[8]([S]B + [-k]A - R) == O`.
    fn verify(&self, public_key: &ExtendedPoint, message: &[u8], sig: &Signature) -> bool {
        let k = self.challenge(&sig.r, public_key, message);
        let neg_k = k.neg();

        let diff = ExtendedPoint::double_scalar_mul(&sig.s, &self.base, &neg_k, public_key)
            .add(&sig.r.neg());

        diff.double().double().double().is_identity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CryptoError;
    use crate::math::subgroup_order;

    #[test]
    fn test_signature_serialization_and_errors() {
        let scheme = Ed25519Scheme::default();
        let secret = Scalar::from_bytes_le_mod_order(&[9u8; 32]);
        let sig = scheme.sign(&secret, b"prefix", b"hello");

        let bytes = sig.to_bytes();
        let parsed = Signature::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.r, sig.r);
        assert_eq!(parsed.s, sig.s);

        // Out-of-range scalar s >= l
        let mut bad_s = bytes;
        let raw_l = subgroup_order().to_bytes_le();
        bad_s[32..32 + raw_l.len()].copy_from_slice(&raw_l);
        assert!(matches!(
            Signature::from_bytes(&bad_s),
            Err(CryptoError::ScalarOutOfRange)
        ));
    }
}
