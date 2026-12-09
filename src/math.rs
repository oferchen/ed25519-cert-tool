use crate::error::{CryptoError, Result};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use std::sync::OnceLock;

const MASK51: u64 = (1u64 << 51) - 1;

/// Subgroup order l = 2^252 + 27742317777372353535851937790883648493
pub fn subgroup_order() -> &'static BigUint {
    static L: OnceLock<BigUint> = OnceLock::new();
    L.get_or_init(|| {
        (BigUint::one() << 252)
            + BigUint::parse_bytes(b"27742317777372353535851937790883648493", 10)
                .expect("valid constant")
    })
}

/// Stack-allocated element of F_{2^255 - 19} in radix-2^51 (5 x 51 = 255 bits).
#[derive(Clone, Copy, Debug)]
pub struct FieldElement(pub [u64; 5]);

impl PartialEq for FieldElement {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}
impl Eq for FieldElement {}

impl FieldElement {
    pub const ZERO: Self = Self([0, 0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0]);

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([v & MASK51, v >> 51, 0, 0, 0])
    }

    /// Loads a 32-byte little-endian integer (clearing bit 255).
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let load8 = |i: usize| u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
        let l0 = load8(0) & MASK51;
        let l1 = (load8(6) >> 3) & MASK51;
        let l2 = (load8(12) >> 6) & MASK51;
        let l3 = (load8(19) >> 1) & MASK51;
        let l4 = (load8(24) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    /// Propagates 51-bit carries across limbs 0..=4 and returns the carry out of limb 4.
    #[inline(always)]
    fn propagate_carries(h: &mut [u64; 5]) -> u64 {
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        for limb in &mut h[1..] {
            *limb += c;
            c = *limb >> 51;
            *limb &= MASK51;
        }
        c
    }

    /// Canonical little-endian 32-byte encoding (constant-time reduction mod p).
    pub fn to_bytes(self) -> [u8; 32] {
        let mut h = self.reduce_weak().0;

        // Compute q = floor((h + 19) / 2^255)
        let mut q = (h[0] + 19) >> 51;
        for limb in &h[1..] {
            q = (limb + q) >> 51;
        }

        // If h >= p, add 19 and carry-reduce to subtract 2^255
        h[0] += 19 * q;
        let _ = Self::propagate_carries(&mut h);

        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    #[inline]
    pub fn is_odd(self) -> bool {
        (self.to_bytes()[0] & 1) == 1
    }

    #[inline]
    fn reduce_weak(self) -> Self {
        let mut h = self.0;
        let c = Self::propagate_carries(&mut h);
        h[0] += c * 19;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        Self(h)
    }

    #[inline]
    pub fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce_weak()
    }

    /// Computes (self - rhs) mod p by adding 2p to prevent underflow.
    #[inline]
    pub fn sub(self, rhs: Self) -> Self {
        const TWO_P_0: u64 = (1u64 << 52) - 38;
        const TWO_P_I: u64 = (1u64 << 52) - 2;
        Self([
            (self.0[0] + TWO_P_0) - rhs.0[0],
            (self.0[1] + TWO_P_I) - rhs.0[1],
            (self.0[2] + TWO_P_I) - rhs.0[2],
            (self.0[3] + TWO_P_I) - rhs.0[3],
            (self.0[4] + TWO_P_I) - rhs.0[4],
        ])
        .reduce_weak()
    }

    #[inline]
    pub fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    /// Schoolbook 5x5 multiplication with inline reduction mod (2^255 - 19).
    #[inline]
    pub fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let (a0, a1, a2, a3, a4) = (
            a[0] as u128,
            a[1] as u128,
            a[2] as u128,
            a[3] as u128,
            a[4] as u128,
        );
        let (b0, b1, b2, b3, b4) = (
            b[0] as u128,
            b[1] as u128,
            b[2] as u128,
            b[3] as u128,
            b[4] as u128,
        );
        let (b1_19, b2_19, b3_19, b4_19) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);

        let c0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let c1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let c2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        Self::reduce_u128([c0, c1, c2, c3, c4])
    }

    #[inline(always)]
    fn reduce_u128(mut c: [u128; 5]) -> Self {
        let mask = MASK51 as u128;
        c[1] += c[0] >> 51;
        c[0] &= mask;
        c[2] += c[1] >> 51;
        c[1] &= mask;
        c[3] += c[2] >> 51;
        c[2] &= mask;
        c[4] += c[3] >> 51;
        c[3] &= mask;
        c[0] += (c[4] >> 51) * 19;
        c[4] &= mask;
        c[1] += c[0] >> 51;
        c[0] &= mask;

        Self([c[0] as u64, c[1] as u64, c[2] as u64, c[3] as u64, c[4] as u64])
    }

    /// Dedicated symmetric squaring mod (2^255 - 19): 15 u128 products instead of 25.
    #[inline]
    pub fn square(self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0.map(|x| x as u128);
        let a0_2 = a0 * 2;
        let a1_2 = a1 * 2;
        let a2_38 = a2 * 38;
        let a3_19 = a3 * 19;
        let a4_19 = a4 * 19;

        let c0 = a0 * a0 + a1_2 * a4_19 + a2_38 * a3;
        let c1 = a0_2 * a1 + a2_38 * a4 + a3 * a3_19;
        let c2 = a0_2 * a2 + a1 * a1 + (a3 * 2) * a4_19;
        let c3 = a0_2 * a3 + a1_2 * a2 + a4 * a4_19;
        let c4 = a0_2 * a4 + a1_2 * a3 + a2 * a2;

        Self::reduce_u128([c0, c1, c2, c3, c4])
    }

    #[inline]
    fn pow2k(mut self, k: u32) -> Self {
        for _ in 0..k {
            self = self.square();
        }
        self
    }

    /// Shared addition-chain prefix returning (a^11, a^(2^250 - 1)) mod p.
    #[inline]
    fn pow250(self) -> (Self, Self) {
        let t0 = self.square();
        let t1 = t0.pow2k(2);
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.square().mul(t2);
        let t5 = t4.pow2k(5).mul(t4);
        let t6 = t5.pow2k(10).mul(t5);
        let t7 = t6.pow2k(20).mul(t6);
        let t8 = t7.pow2k(10).mul(t5);
        let t9 = t8.pow2k(50).mul(t8);
        let t10 = t9.pow2k(100).mul(t9);
        let t11 = t10.pow2k(50).mul(t8);
        (t3, t11)
    }

    /// Computes a^(2^252 - 3) via optimal addition chain.
    pub fn pow22523(self) -> Self {
        let (_, t11) = self.pow250();
        t11.pow2k(2).mul(self)
    }

    /// Multiplicative inverse: a^(p-2) = a^(2^255 - 21) mod p (254 sq + 11 mul).
    pub fn inv(self) -> Self {
        let (t3, t11) = self.pow250();
        t11.pow2k(5).mul(t3)
    }
}

/// Scalar in Z_l.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scalar(BigUint);

impl Scalar {
    pub fn from_bytes_le_mod_order(bytes: &[u8]) -> Self {
        Self(BigUint::from_bytes_le(bytes) % subgroup_order())
    }

    pub fn from_bytes_le_strict(bytes: &[u8; 32]) -> Result<Self> {
        let val = BigUint::from_bytes_le(bytes);
        if &val >= subgroup_order() {
            return Err(CryptoError::ScalarOutOfRange);
        }
        Ok(Self(val))
    }

    pub fn to_bytes_le(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let raw = self.0.to_bytes_le();
        out[..raw.len()].copy_from_slice(&raw);
        out
    }

    pub fn add(&self, rhs: &Self) -> Self {
        Self((&self.0 + &rhs.0) % subgroup_order())
    }

    pub fn mul(&self, rhs: &Self) -> Self {
        Self((&self.0 * &rhs.0) % subgroup_order())
    }

    pub fn neg(&self) -> Self {
        if self.0.is_zero() {
            self.clone()
        } else {
            Self(subgroup_order() - &self.0)
        }
    }

    #[inline]
    pub fn bit(&self, i: u64) -> bool {
        self.0.bit(i)
    }

    pub fn bits(&self) -> u64 {
        self.0.bits()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_field_arithmetic_and_canonical_reduction() {
        let p_bytes: [u8; 32] = [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ];
        let p_elem = FieldElement::from_bytes(&p_bytes);
        assert_eq!(p_elem, FieldElement::ZERO);

        let a = FieldElement::from_bytes(&[0x5au8; 32]);
        let b = FieldElement::from_bytes(&[0xa5u8; 32]);
        assert_eq!(a.square(), a.mul(a));
        assert_eq!(b.square(), b.mul(b));
        assert_eq!(a.add(a.neg()), FieldElement::ZERO);
        assert_eq!(a.sub(b).add(b), a);
        assert_eq!(FieldElement::ZERO.sub(FieldElement::ONE).add(FieldElement::ONE), FieldElement::ZERO);
        assert_eq!(a.mul(a.inv()), FieldElement::ONE);
        assert_eq!(FieldElement::ZERO.inv(), FieldElement::ZERO);
        assert!(FieldElement::from_u64(7).is_odd());
        assert!(!FieldElement::from_u64(8).is_odd());
        assert_eq!(FieldElement::ONE.pow22523(), FieldElement::ONE);

        // Bit 255 is cleared by from_bytes
        let mut high = [0u8; 32];
        high[0] = 5;
        high[31] = 0x80;
        assert_eq!(FieldElement::from_bytes(&high), FieldElement::from_u64(5));
    }

    #[test]
    fn test_scalar_arithmetic_and_strict_bounds() {
        let zero = Scalar::from_bytes_le_mod_order(&[0u8; 32]);
        assert_eq!(zero.neg(), zero);
        assert_eq!(zero.bits(), 0);
        assert!(!zero.bit(0));

        let mut l_bytes = [0u8; 32];
        let raw_l = subgroup_order().to_bytes_le();
        l_bytes[..raw_l.len()].copy_from_slice(&raw_l);
        assert!(matches!(
            Scalar::from_bytes_le_strict(&l_bytes),
            Err(CryptoError::ScalarOutOfRange)
        ));

        let a = Scalar::from_bytes_le_mod_order(&[11u8; 32]);
        let b = Scalar::from_bytes_le_mod_order(&[29u8; 32]);
        assert_eq!(a.add(&a.neg()), zero);
        assert_eq!(a.mul(&b), b.mul(&a));
        let roundtrip = Scalar::from_bytes_le_strict(&a.to_bytes_le()).unwrap();
        assert_eq!(a, roundtrip);
    }
}
