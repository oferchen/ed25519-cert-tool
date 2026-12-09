//! Twisted Edwards Curve25519 (`-x^2 + y^2 = 1 + d*x^2*y^2 mod p`) in extended coordinates.

use crate::error::{CryptoError, Result};
use crate::math::{FieldElement, Scalar};
use num_bigint::BigUint;
use std::sync::OnceLock;

/// Curve constant d = -121665 / 121666 mod p.
pub fn curve_d() -> FieldElement {
    static D: OnceLock<FieldElement> = OnceLock::new();
    *D.get_or_init(|| {
        FieldElement::from_u64(121665)
            .neg()
            .mul(FieldElement::from_u64(121666).inv())
    })
}

#[inline]
fn curve_2d() -> FieldElement {
    static D2: OnceLock<FieldElement> = OnceLock::new();
    *D2.get_or_init(|| {
        let d = curve_d();
        d.add(d)
    })
}

fn sqrt_neg1() -> FieldElement {
    static S: OnceLock<FieldElement> = OnceLock::new();
    *S.get_or_init(|| {
        let t = FieldElement::from_u64(2).pow22523();
        t.square().mul(FieldElement::from_u64(2))
    })
}

/// Extended Twisted Edwards point (X : Y : Z : T) where x = X/Z, y = Y/Z, xy = T/Z.
#[derive(Clone, Copy, Debug)]
pub struct ExtendedPoint {
    x: FieldElement,
    y: FieldElement,
    z: FieldElement,
    t: FieldElement,
}

impl PartialEq for ExtendedPoint {
    /// Zero-inversion projective equality: X1*Z2 == X2*Z1 and Y1*Z2 == Y2*Z1.
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.x.mul(other.z) == other.x.mul(self.z) && self.y.mul(other.z) == other.y.mul(self.z)
    }
}
impl Eq for ExtendedPoint {}

impl ExtendedPoint {
    pub const IDENTITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ONE,
        z: FieldElement::ONE,
        t: FieldElement::ZERO,
    };

    pub fn base_point() -> Self {
        static BASE: OnceLock<ExtendedPoint> = OnceLock::new();
        *BASE.get_or_init(|| {
            let mut y_bytes = FieldElement::from_u64(4)
                .mul(FieldElement::from_u64(5).inv())
                .to_bytes();
            y_bytes[31] &= 0x7F;
            Self::decode(&y_bytes).expect("valid RFC 8032 base point")
        })
    }

    #[inline]
    pub fn is_identity(&self) -> bool {
        self.x.is_zero() && self.y.sub(self.z).is_zero()
    }

    /// Returns `true` if `[8]P == O` (torsion subgroup `E(F_p)[8]`).
    #[inline]
    pub fn is_small_order(&self) -> bool {
        self.double().double().double().is_identity()
    }

    /// Returns `true` if `P != O` and `[l]P == O` (prime-order subgroup).
    pub fn is_in_prime_subgroup(&self) -> bool {
        !self.is_identity()
            && self
                .scalar_mul_biguint(crate::math::subgroup_order())
                .is_identity()
    }

    /// Verifies projective curve equation: (-X^2 + Y^2)*Z^2 == Z^4 + d*X^2*Y^2.
    pub fn is_on_curve(&self) -> bool {
        let x2 = self.x.square();
        let y2 = self.y.square();
        let z2 = self.z.square();
        let z4 = z2.square();
        let lhs = y2.sub(x2).mul(z2);
        let rhs = z4.add(curve_d().mul(x2).mul(y2));
        lhs == rhs
    }

    #[inline]
    pub fn neg(&self) -> Self {
        Self {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
            t: self.t.neg(),
        }
    }

    /// Complete unified addition (Hisil et al. 2008, a = -1): 0 inversions.
    #[inline]
    pub fn add(&self, rhs: &Self) -> Self {
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(curve_2d()).mul(rhs.t);
        let d = self.z.mul(rhs.z);
        let d = d.add(d);

        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);

        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Dedicated doubling in extended coordinates (a = -1): 4S + 4M, 0 inversions.
    #[inline]
    pub fn double(&self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square();
        let c = c.add(c);
        let h = a.add(b);
        let e = h.sub(self.x.add(self.y).square());
        let g = a.sub(b);
        let f = c.add(g);

        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Constant-time conditional select between `self` (`choice == 0`) and `other` (`choice == 1`).
    #[inline(always)]
    fn ct_select(&self, other: &Self, choice: u64) -> Self {
        Self {
            x: self.x.ct_select(other.x, choice),
            y: self.y.ct_select(other.y, choice),
            z: self.z.ct_select(other.z, choice),
            t: self.t.ct_select(other.t, choice),
        }
    }

    /// Constant-time table lookup scanning all 16 entries without secret-dependent indexing.
    #[inline]
    fn ct_table_lookup(table: &[Self; 16], index: usize) -> Self {
        let mut res = Self::IDENTITY;
        let idx = index as u64;
        for (i, entry) in table.iter().enumerate() {
            let diff = (i as u64) ^ idx;
            let eq = 1 ^ ((diff | diff.wrapping_neg()) >> 63);
            res = res.ct_select(entry, eq);
        }
        res
    }

    #[inline]
    fn build_window_table(&self) -> [Self; 16] {
        let mut table = [Self::IDENTITY; 16];
        table[1] = *self;
        for i in 2..16 {
            table[i] = if i % 2 == 0 {
                table[i / 2].double()
            } else {
                table[i - 1].add(self)
            };
        }
        table
    }

    /// Constant-time fixed 4-bit window scalar multiplication (fixed 64 windows, 0 secret branches).
    pub fn scalar_mul(&self, k: &Scalar) -> Self {
        let table = self.build_window_table();
        let mut acc = Self::IDENTITY;
        for w in (0..64usize).rev() {
            if w < 63 {
                acc = acc.double().double().double().double();
            }
            let nib = k.nibble_at(w);
            acc = acc.add(&Self::ct_table_lookup(&table, nib));
        }
        acc
    }

    /// Constant-time precomputed fixed-base multiplication `[k]B` (0 point doublings).
    pub fn scalar_mul_base(k: &Scalar) -> Self {
        static BASE_TABLE: OnceLock<Box<[[ExtendedPoint; 16]; 64]>> = OnceLock::new();
        let table = BASE_TABLE.get_or_init(|| {
            let mut tbl = Box::new([[Self::IDENTITY; 16]; 64]);
            let mut base_w = Self::base_point();
            for row in tbl.iter_mut() {
                *row = base_w.build_window_table();
                base_w = base_w.double().double().double().double();
            }
            tbl
        });

        let mut acc = Self::IDENTITY;
        for (w, row) in table.iter().enumerate() {
            let nib = k.nibble_at(w);
            acc = acc.add(&Self::ct_table_lookup(row, nib));
        }
        acc
    }

    /// Unreduced `BigUint` scalar multiplication (used for proving `[l]B == O`).
    pub fn scalar_mul_biguint(&self, k: &BigUint) -> Self {
        let bits = k.bits();
        if bits == 0 {
            return Self::IDENTITY;
        }
        let table = self.build_window_table();
        let num_windows = bits.div_ceil(4);
        let mut acc = Self::IDENTITY;
        for w in (0..num_windows).rev() {
            if w + 1 < num_windows {
                acc = acc.double().double().double().double();
            }
            let base = w * 4;
            let mut nib = 0usize;
            for offset in (0..4).rev() {
                nib <<= 1;
                let idx = base + offset;
                if idx < bits && k.bit(idx) {
                    nib |= 1;
                }
            }
            if nib != 0 {
                acc = acc.add(&table[nib]);
            }
        }
        acc
    }

    /// Variable-time 2-bit joint-window Shamir's trick: computes `[a]P + [b]Q`.
    ///
    /// # Security
    /// Variable-time in `a`, `b`, and `max_bits`; use **only** with public scalars (e.g. verification).
    pub fn double_scalar_mul(a: &Scalar, p: &Self, b: &Scalar, q: &Self) -> Self {
        let max_bits = a.bits().max(b.bits());
        if max_bits == 0 {
            return Self::IDENTITY;
        }

        let mut table = [Self::IDENTITY; 16];
        table[1] = *q;
        table[2] = q.double();
        table[3] = table[2].add(q);
        table[4] = *p;
        table[8] = p.double();
        table[12] = table[8].add(p);
        for i in 1..4 {
            let p_part = table[i << 2];
            for j in 1..4 {
                table[(i << 2) | j] = p_part.add(&table[j]);
            }
        }

        let num_windows = max_bits.div_ceil(2);
        let mut acc = Self::IDENTITY;
        for w in (0..num_windows).rev() {
            if w + 1 < num_windows {
                acc = acc.double().double();
            }
            let base = w * 2;
            let ai = ((a.bit(base + 1) as usize) << 1) | (a.bit(base) as usize);
            let bj = ((b.bit(base + 1) as usize) << 1) | (b.bit(base) as usize);
            let idx = (ai << 2) | bj;
            if idx != 0 {
                acc = acc.add(&table[idx]);
            }
        }
        acc
    }

    /// RFC 8032 compressed 32-byte encoding (single inversion).
    pub fn encode(&self) -> [u8; 32] {
        let z_inv = self.z.inv();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);

        let mut out = y.to_bytes();
        if x.is_odd() {
            out[31] |= 0x80;
        }
        out
    }

    /// Strict RFC 8032 Section 5.1.3 point decompression (rejects noncanonical `y >= p` and `-0`).
    pub fn decode(bytes: &[u8; 32]) -> Result<Self> {
        let x_sign_odd = (bytes[31] & 0x80) != 0;
        let y =
            FieldElement::from_bytes_canonical(bytes).ok_or(CryptoError::InvalidPointEncoding)?;

        let y2 = y.square();
        let u = y2.sub(FieldElement::ONE);
        let v = curve_d().mul(y2).add(FieldElement::ONE);

        let v3 = v.square().mul(v);
        let v7 = v3.square().mul(v);
        let uv7 = u.mul(v7);
        let mut x = u.mul(v3).mul(uv7.pow22523());

        let vx2 = v.mul(x.square());
        if vx2 != u {
            if vx2 == u.neg() {
                x = x.mul(sqrt_neg1());
            } else {
                return Err(CryptoError::InvalidPointEncoding);
            }
        }

        if x.is_zero() && x_sign_odd {
            return Err(CryptoError::InvalidPointEncoding);
        }

        if x.is_odd() != x_sign_odd {
            x = x.neg();
        }

        Ok(Self {
            x,
            y,
            z: FieldElement::ONE,
            t: x.mul(y),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_point_group_laws_and_compression() {
        let base = ExtendedPoint::base_point();
        assert!(ExtendedPoint::IDENTITY.is_identity());
        assert!(ExtendedPoint::IDENTITY.is_on_curve());
        assert!(base.add(&base.neg()).is_identity());
        assert_eq!(base.add(&base), base.double());

        let s1 = Scalar::from_bytes_le_mod_order(&[7u8; 32]);
        let s2 = Scalar::from_bytes_le_mod_order(&[13u8; 32]);
        let p = base.scalar_mul(&s1);
        let q = base.scalar_mul(&s2);
        assert!(p.is_on_curve());
        assert_eq!(
            ExtendedPoint::double_scalar_mul(&s1, &p, &s2, &q),
            p.scalar_mul(&s1).add(&q.scalar_mul(&s2))
        );

        // Exercise both x-parity branches (pos and neg)
        let neg_base = base.neg();
        assert_eq!(ExtendedPoint::decode(&neg_base.encode()).unwrap(), neg_base);

        // Exercise sqrt_neg1 branch (vx^2 == -u) and invalid encoding branch
        let mut found_neg_u = false;
        let mut found_invalid = false;
        for byte in 2u8..=40 {
            let mut candidate = [0u8; 32];
            candidate[0] = byte;
            match ExtendedPoint::decode(&candidate) {
                Ok(pt) => {
                    assert!(pt.is_on_curve());
                    found_neg_u = true;
                }
                Err(CryptoError::InvalidPointEncoding) => {
                    found_invalid = true;
                }
                Err(_) => unreachable!(),
            }
            if found_neg_u && found_invalid {
                break;
            }
        }
        assert!(found_invalid);
        assert!(found_neg_u);

        let zero = Scalar::from_bytes_le_mod_order(&[0u8; 32]);
        assert!(base.scalar_mul(&zero).is_identity());
        assert!(ExtendedPoint::scalar_mul_base(&zero).is_identity());
        assert_eq!(ExtendedPoint::scalar_mul_base(&s1), p);
        assert!(ExtendedPoint::double_scalar_mul(&zero, &p, &zero, &q).is_identity());

        // Adversarial decoding: reject noncanonical y >= p (y == p and y == p + 1)
        let noncanonical_p: [u8; 32] = [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ];
        assert!(matches!(
            ExtendedPoint::decode(&noncanonical_p),
            Err(CryptoError::InvalidPointEncoding)
        ));
        let mut noncanonical_p1 = noncanonical_p;
        noncanonical_p1[0] = 0xee;
        assert!(matches!(
            ExtendedPoint::decode(&noncanonical_p1),
            Err(CryptoError::InvalidPointEncoding)
        ));

        // Adversarial decoding: reject negative zero (y = 1, x = 0, sign bit = 1)
        let mut neg_zero_identity = [0u8; 32];
        neg_zero_identity[0] = 1;
        neg_zero_identity[31] = 0x80;
        assert!(matches!(
            ExtendedPoint::decode(&neg_zero_identity),
            Err(CryptoError::InvalidPointEncoding)
        ));
    }
}
