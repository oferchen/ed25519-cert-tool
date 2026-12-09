//! Prime-field arithmetic over `F_{2^255 - 19}` in radix-2^51 and scalar arithmetic over `Z_l`.

use crate::error::{CryptoError, Result};
use num_bigint::BigUint;
use num_traits::One;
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

/// Stack-allocated element of `F_{2^255 - 19}` in radix-2^51 (5 x 51 = 255 bits).
#[derive(Clone, Copy, Debug)]
pub struct FieldElement([u64; 5]);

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
        Self(crate::simd::add_limbs_5(self.0, rhs.0)).reduce_weak()
    }

    /// Computes (self - rhs) mod p by adding 2p to prevent underflow.
    #[inline]
    pub fn sub(self, rhs: Self) -> Self {
        const TWO_P_0: u64 = (1u64 << 52) - 38;
        const TWO_P_I: u64 = (1u64 << 52) - 2;
        const BIAS: [u64; 5] = [TWO_P_0, TWO_P_I, TWO_P_I, TWO_P_I, TWO_P_I];
        Self(crate::simd::sub_limbs_5_biased(self.0, BIAS, rhs.0)).reduce_weak()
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

        Self([
            c[0] as u64,
            c[1] as u64,
            c[2] as u64,
            c[3] as u64,
            c[4] as u64,
        ])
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

    /// Loads a 32-byte little-endian integer (clearing bit 255), returning `None` if `>= 2^255 - 19`.
    pub fn from_bytes_canonical(bytes: &[u8; 32]) -> Option<Self> {
        const P_LIMBS_255: [u64; 4] = [
            0xffffffffffffffed,
            0xffffffffffffffff,
            0xffffffffffffffff,
            0x7fffffffffffffff,
        ];
        let mut b = *bytes;
        b[31] &= 0x7f;
        let w = [
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
            u64::from_le_bytes(b[16..24].try_into().unwrap()),
            u64::from_le_bytes(b[24..32].try_into().unwrap()),
        ];
        // Constant-time check: w < P_LIMBS_255 iff borrow == 1 after w - P_LIMBS_255.
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = w[i].overflowing_sub(P_LIMBS_255[i]);
            let (_, b2) = d1.overflowing_sub(borrow);
            borrow = (b1 | b2) as u64;
        }
        if borrow == 0 {
            return None;
        }
        Some(Self::from_bytes(&b))
    }

    #[inline]
    pub fn is_zero(self) -> bool {
        self.to_bytes() == [0u8; 32]
    }

    /// Constant-time conditional select: returns `self` if `choice == 0`, `other` if `choice == 1`.
    #[inline(always)]
    pub(crate) fn ct_select(self, other: Self, choice: u64) -> Self {
        let mask = 0u64.wrapping_sub(choice & 1);
        Self([
            self.0[0] ^ (mask & (self.0[0] ^ other.0[0])),
            self.0[1] ^ (mask & (self.0[1] ^ other.0[1])),
            self.0[2] ^ (mask & (self.0[2] ^ other.0[2])),
            self.0[3] ^ (mask & (self.0[3] ^ other.0[3])),
            self.0[4] ^ (mask & (self.0[4] ^ other.0[4])),
        ])
    }
}

/// Subgroup order `l = 2^252 + 27742317777372353535851937790883648493` in little-endian `[u64; 4]`.
const L_LIMBS: [u64; 4] = [
    0x5812631a5cf5d3ed,
    0x14def9dea2f79cd6,
    0x0000000000000000,
    0x1000000000000000,
];

/// Constant-time, stack-allocated scalar in `Z_l` (`[u64; 4]`, little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scalar([u64; 4]);

impl Scalar {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    /// Constant-time conditional select: returns `a` if `choice == 0`, `b` if `choice == 1`.
    #[inline(always)]
    pub fn ct_select(a: &Self, b: &Self, choice: u64) -> Self {
        let mask = 0u64.wrapping_sub(choice & 1);
        Self([
            a.0[0] ^ (mask & (a.0[0] ^ b.0[0])),
            a.0[1] ^ (mask & (a.0[1] ^ b.0[1])),
            a.0[2] ^ (mask & (a.0[2] ^ b.0[2])),
            a.0[3] ^ (mask & (a.0[3] ^ b.0[3])),
        ])
    }

    /// Subtracts `L_LIMBS` from `a`, returning `(a - L, borrow)` where `borrow == 1` iff `a < L`.
    #[inline(always)]
    fn sub_l(a: [u64; 4]) -> ([u64; 4], u64) {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = a[i].overflowing_sub(L_LIMBS[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = (b1 | b2) as u64;
        }
        (out, borrow)
    }

    /// Constant-time reduction of any little-endian byte slice modulo `l`.
    ///
    /// Uses constant-time 512-bit Barrett reduction when `bytes.len() <= 64`.
    pub fn from_bytes_le_mod_order(bytes: &[u8]) -> Self {
        if bytes.len() <= 64 {
            let mut buf = [0u8; 64];
            buf[..bytes.len()].copy_from_slice(bytes);
            let mut limbs = [0u64; 8];
            for (i, slot) in limbs.iter_mut().enumerate() {
                *slot = u64::from_le_bytes(buf[i * 8..(i + 1) * 8].try_into().unwrap());
            }
            return Self::reduce_512_mod_l(limbs);
        }
        let mut acc = Self::ZERO;
        for &byte in bytes.iter().rev() {
            for bit_idx in (0..8).rev() {
                acc = acc.add(&acc);
                let bit = ((byte >> bit_idx) & 1) as u64;
                let sum = acc.add(&Self::ONE);
                acc = Self::ct_select(&acc, &sum, bit);
            }
        }
        acc
    }

    #[inline(always)]
    fn ct_sub_l_if_ge(a: [u64; 4]) -> [u64; 4] {
        let (reduced, borrow) = Self::sub_l(a);
        let mask = 0u64.wrapping_sub(borrow & 1);
        [
            reduced[0] ^ (mask & (reduced[0] ^ a[0])),
            reduced[1] ^ (mask & (reduced[1] ^ a[1])),
            reduced[2] ^ (mask & (reduced[2] ^ a[2])),
            reduced[3] ^ (mask & (reduced[3] ^ a[3])),
        ]
    }

    /// Constant-time 512-bit Barrett reduction modulo `l` using `mu = floor(2^512 / l)`.
    fn reduce_512_mod_l(x: [u64; 8]) -> Self {
        const MU_LIMBS: [u64; 5] = [
            0xed9ce5a30a2c131b,
            0x2106215d086329a7,
            0xffffffffffffffeb,
            0xffffffffffffffff,
            0xf,
        ];

        // q1 = x >> 252
        let q1 = [
            (x[3] >> 60) | (x[4] << 4),
            (x[4] >> 60) | (x[5] << 4),
            (x[5] >> 60) | (x[6] << 4),
            (x[6] >> 60) | (x[7] << 4),
            x[7] >> 60,
        ];

        // q2 = q1 * MU_LIMBS (5x5 -> 10 limbs)
        let mut q2 = [0u64; 10];
        for i in 0..5 {
            let mut carry = 0u128;
            for j in 0..5 {
                let prod = (q1[i] as u128) * (MU_LIMBS[j] as u128) + (q2[i + j] as u128) + carry;
                q2[i + j] = prod as u64;
                carry = prod >> 64;
            }
            q2[i + 5] = carry as u64;
        }

        // q3 = (q2 >> 260) mod 2^256
        let q3 = [
            (q2[4] >> 4) | (q2[5] << 60),
            (q2[5] >> 4) | (q2[6] << 60),
            (q2[6] >> 4) | (q2[7] << 60),
            (q2[7] >> 4) | (q2[8] << 60),
        ];

        // ql_low = (q3 * L_LIMBS) mod 2^256
        let mut ql = [0u64; 4];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..(4 - i) {
                let prod = (q3[i] as u128) * (L_LIMBS[j] as u128) + (ql[i + j] as u128) + carry;
                ql[i + j] = prod as u64;
                carry = prod >> 64;
            }
        }

        // r = (x[0..4] - ql) mod 2^256
        let mut r = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = x[i].overflowing_sub(ql[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            r[i] = d2;
            borrow = (b1 | b2) as u64;
        }

        r = Self::ct_sub_l_if_ge(r);
        r = Self::ct_sub_l_if_ge(r);
        Self(r)
    }

    /// RFC 8032 Section 5.1.5 bit-clamped 32-byte scalar derivation.
    pub fn from_bytes_clamped(bytes: &[u8; 32]) -> Self {
        let mut clamped = *bytes;
        clamped[0] &= 248;
        clamped[31] &= 127;
        clamped[31] |= 64;
        let scalar = Self::from_bytes_le_mod_order(&clamped);
        for b in &mut clamped {
            // SAFETY: Overwrites temporary clamped secret scalar bytes before return.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        scalar
    }

    pub fn from_bytes_le_strict(bytes: &[u8; 32]) -> Result<Self> {
        let limbs = [
            u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        ];
        let (_, borrow) = Self::sub_l(limbs);
        if borrow == 0 {
            return Err(CryptoError::ScalarOutOfRange);
        }
        Ok(Self(limbs))
    }

    pub fn to_bytes_le(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    /// Constant-time modular addition `(self + rhs) mod l`.
    #[inline]
    pub fn add(&self, rhs: &Self) -> Self {
        let mut sum = [0u64; 4];
        let mut carry = 0u64;
        for (i, slot) in sum.iter_mut().enumerate() {
            let (s1, c1) = self.0[i].overflowing_add(rhs.0[i]);
            let (s2, c2) = s1.overflowing_add(carry);
            *slot = s2;
            carry = (c1 | c2) as u64;
        }
        let (reduced, borrow) = Self::sub_l(sum);
        // If carry == 1 or borrow == 0, sum >= L so return reduced.
        let use_sum = borrow & (carry ^ 1);
        Self::ct_select(&Self(reduced), &Self(sum), use_sum)
    }

    /// Constant-time modular multiplication `(self * rhs) mod l` via Barrett reduction.
    pub fn mul(&self, rhs: &Self) -> Self {
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let p = (self.0[i] as u128) * (rhs.0[j] as u128) + (prod[i + j] as u128) + carry;
                prod[i + j] = p as u64;
                carry = p >> 64;
            }
            prod[i + 4] = carry as u64;
        }
        Self::reduce_512_mod_l(prod)
    }

    /// Constant-time modular negation `(-self) mod l`.
    #[inline]
    pub fn neg(&self) -> Self {
        let mut diff = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d1, b1) = L_LIMBS[i].overflowing_sub(self.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[i] = d2;
            borrow = (b1 | b2) as u64;
        }
        let any = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        let is_nonzero = (any | any.wrapping_neg()) >> 63;
        Self::ct_select(&Self::ZERO, &Self(diff), is_nonzero)
    }

    #[inline]
    pub fn bit(&self, i: u64) -> bool {
        if i >= 256 {
            false
        } else {
            ((self.0[(i / 64) as usize] >> (i % 64)) & 1) == 1
        }
    }

    pub fn bits(&self) -> u64 {
        for limb_idx in (0..4).rev() {
            if self.0[limb_idx] != 0 {
                return (limb_idx as u64) * 64 + (64 - self.0[limb_idx].leading_zeros() as u64);
            }
        }
        0
    }

    /// Returns the 4-bit window `w` (`0..64`) for constant-time windowed scalar multiplication.
    #[inline(always)]
    pub(crate) fn nibble_at(&self, w: usize) -> usize {
        ((self.0[w / 16] >> ((w % 16) * 4)) & 0x0f) as usize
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
        assert_eq!(
            FieldElement::ZERO
                .sub(FieldElement::ONE)
                .add(FieldElement::ONE),
            FieldElement::ZERO
        );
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

    #[test]
    fn test_biguint_reference_oracle_field_and_scalar() {
        let p = (BigUint::one() << 255) - BigUint::from(19u64);
        let l = subgroup_order();

        let mut state: u64 = 0x9e3779b97f4a7c15;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for _ in 0..200 {
            let mut a_bytes = [0u8; 64];
            let mut b_bytes = [0u8; 64];
            for chunk in a_bytes.chunks_mut(8) {
                chunk.copy_from_slice(&next_u64().to_le_bytes());
            }
            for chunk in b_bytes.chunks_mut(8) {
                chunk.copy_from_slice(&next_u64().to_le_bytes());
            }

            // FieldElement oracle (32-byte inputs with bit 255 cleared)
            let a32: [u8; 32] = a_bytes[..32].try_into().unwrap();
            let b32: [u8; 32] = b_bytes[..32].try_into().unwrap();
            let fa = FieldElement::from_bytes(&a32);
            let fb = FieldElement::from_bytes(&b32);

            let mut a32_masked = a32;
            a32_masked[31] &= 0x7f;
            let mut b32_masked = b32;
            b32_masked[31] &= 0x7f;
            let ba = BigUint::from_bytes_le(&a32_masked) % &p;
            let bb = BigUint::from_bytes_le(&b32_masked) % &p;

            assert_eq!(
                BigUint::from_bytes_le(&fa.add(fb).to_bytes()),
                (&ba + &bb) % &p
            );
            assert_eq!(
                BigUint::from_bytes_le(&fa.sub(fb).to_bytes()),
                (&ba + &p - &bb) % &p
            );
            assert_eq!(
                BigUint::from_bytes_le(&fa.mul(fb).to_bytes()),
                (&ba * &bb) % &p
            );
            assert_eq!(
                BigUint::from_bytes_le(&fa.square().to_bytes()),
                (&ba * &ba) % &p
            );

            // Scalar oracle (64-byte SHA-512 style wide reduction)
            let sa = Scalar::from_bytes_le_mod_order(&a_bytes);
            let sb = Scalar::from_bytes_le_mod_order(&b_bytes);
            let s_ba = BigUint::from_bytes_le(&a_bytes) % l;
            let s_bb = BigUint::from_bytes_le(&b_bytes) % l;

            assert_eq!(BigUint::from_bytes_le(&sa.to_bytes_le()), s_ba);
            assert_eq!(BigUint::from_bytes_le(&sb.to_bytes_le()), s_bb);
            assert_eq!(
                BigUint::from_bytes_le(&sa.add(&sb).to_bytes_le()),
                (&s_ba + &s_bb) % l
            );
            assert_eq!(
                BigUint::from_bytes_le(&sa.mul(&sb).to_bytes_le()),
                (&s_ba * &s_bb) % l
            );
            assert_eq!(
                BigUint::from_bytes_le(&sa.neg().to_bytes_le()),
                if s_ba == BigUint::from(0u64) {
                    BigUint::from(0u64)
                } else {
                    l - &s_ba
                }
            );
        }
    }

    #[test]
    fn test_scalar_barrett_boundaries_and_wide_inputs() {
        let l = subgroup_order();
        let mut boundary_cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0],
            vec![1],
            (l - BigUint::one()).to_bytes_le(),
            l.to_bytes_le(),
            (l + BigUint::one()).to_bytes_le(),
            vec![0xff; 32], // 2^256 - 1
            (BigUint::one() << 256u32).to_bytes_le(),
            vec![0xff; 64], // 2^512 - 1
            vec![0xaa; 65], // >64B fallback path
            vec![0xff; 96], // >64B fallback path
        ];
        // Also test (l - 1)^2
        boundary_cases.push(((l - BigUint::one()) * (l - BigUint::one())).to_bytes_le());

        for bytes in boundary_cases {
            let s = Scalar::from_bytes_le_mod_order(&bytes);
            let expected = BigUint::from_bytes_le(&bytes) % l;
            assert_eq!(BigUint::from_bytes_le(&s.to_bytes_le()), expected);

            let l_minus_1 = Scalar::from_bytes_le_mod_order(&(l - BigUint::one()).to_bytes_le());
            assert_eq!(
                BigUint::from_bytes_le(&s.mul(&l_minus_1).to_bytes_le()),
                (&expected * (l - BigUint::one())) % l
            );
        }
    }
}
