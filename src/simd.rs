//! CPU-dispatched SIMD limb arithmetic (AArch64 NEON, x86_64 AVX2/SSE2, and scalar fallback).

/// Returns the active SIMD backend selected for the current CPU.
#[inline]
pub fn active_backend() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            return "aarch64-neon";
        }
        "aarch64-scalar"
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return "x86_64-avx2";
        }
        "x86_64-sse2"
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        "scalar"
    }
}

/// Element-wise limb addition `a[i] + b[i]` for 5 `u64` limbs.
#[inline(always)]
pub fn add_limbs_5(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON is enabled at compile time on this target.
        return unsafe { neon::add_limbs_5(a, b) };
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            // SAFETY: NEON availability was verified by `is_aarch64_feature_detected!("neon")`.
            return unsafe { neon::add_limbs_5(a, b) };
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability was verified by `is_x86_feature_detected!("avx2")`.
            return unsafe { x86::add_limbs_5_avx2(a, b) };
        }
        // SAFETY: SSE2 is baseline on all x86_64 targets.
        return unsafe { x86::add_limbs_5_sse2(a, b) };
    }
    #[allow(unreachable_code)]
    scalar::add_limbs_5(a, b)
}

/// Element-wise limb subtraction `(a[i] + bias[i]) - b[i]` for 5 `u64` limbs.
#[inline(always)]
pub fn sub_limbs_5_biased(a: [u64; 5], bias: [u64; 5], b: [u64; 5]) -> [u64; 5] {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: NEON is enabled at compile time on this target.
        return unsafe { neon::sub_limbs_5_biased(a, bias, b) };
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "neon")))]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            // SAFETY: NEON availability was verified by `is_aarch64_feature_detected!("neon")`.
            return unsafe { neon::sub_limbs_5_biased(a, bias, b) };
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability was verified by `is_x86_feature_detected!("avx2")`.
            return unsafe { x86::sub_limbs_5_biased_avx2(a, bias, b) };
        }
        // SAFETY: SSE2 is baseline on all x86_64 targets.
        return unsafe { x86::sub_limbs_5_biased_sse2(a, bias, b) };
    }
    #[allow(unreachable_code)]
    scalar::sub_limbs_5_biased(a, bias, b)
}

pub(crate) mod scalar {
    #[inline(always)]
    pub fn add_limbs_5(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
        [
            a[0] + b[0],
            a[1] + b[1],
            a[2] + b[2],
            a[3] + b[3],
            a[4] + b[4],
        ]
    }

    #[inline(always)]
    pub fn sub_limbs_5_biased(a: [u64; 5], bias: [u64; 5], b: [u64; 5]) -> [u64; 5] {
        [
            (a[0] + bias[0]) - b[0],
            (a[1] + bias[1]) - b[1],
            (a[2] + bias[2]) - b[2],
            (a[3] + bias[3]) - b[3],
            (a[4] + bias[4]) - b[4],
        ]
    }
}

#[cfg(target_arch = "aarch64")]
mod neon {
    use std::arch::aarch64::{vaddq_u64, vld1q_u64, vst1q_u64, vsubq_u64};

    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn add_limbs_5(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
        let mut out = [0u64; 5];
        // SAFETY: `[u64; 5]` has 5 contiguous `u64` elements; indices 0..2 and 2..4 are in-bounds.
        unsafe {
            let a01 = vld1q_u64(a.as_ptr());
            let b01 = vld1q_u64(b.as_ptr());
            vst1q_u64(out.as_mut_ptr(), vaddq_u64(a01, b01));

            let a23 = vld1q_u64(a.as_ptr().add(2));
            let b23 = vld1q_u64(b.as_ptr().add(2));
            vst1q_u64(out.as_mut_ptr().add(2), vaddq_u64(a23, b23));
        }
        out[4] = a[4] + b[4];
        out
    }

    #[target_feature(enable = "neon")]
    #[inline]
    pub unsafe fn sub_limbs_5_biased(a: [u64; 5], bias: [u64; 5], b: [u64; 5]) -> [u64; 5] {
        let mut out = [0u64; 5];
        // SAFETY: `[u64; 5]` has 5 contiguous `u64` elements; indices 0..2 and 2..4 are in-bounds.
        unsafe {
            let a01 = vld1q_u64(a.as_ptr());
            let p01 = vld1q_u64(bias.as_ptr());
            let b01 = vld1q_u64(b.as_ptr());
            vst1q_u64(out.as_mut_ptr(), vsubq_u64(vaddq_u64(a01, p01), b01));

            let a23 = vld1q_u64(a.as_ptr().add(2));
            let p23 = vld1q_u64(bias.as_ptr().add(2));
            let b23 = vld1q_u64(b.as_ptr().add(2));
            vst1q_u64(out.as_mut_ptr().add(2), vsubq_u64(vaddq_u64(a23, p23), b23));
        }
        out[4] = (a[4] + bias[4]) - b[4];
        out
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use std::arch::x86_64::{
        __m128i, __m256i, _mm256_add_epi64, _mm256_loadu_si256, _mm256_storeu_si256,
        _mm256_sub_epi64, _mm_add_epi64, _mm_loadu_si128, _mm_storeu_si128, _mm_sub_epi64,
    };

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn add_limbs_5_avx2(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
        let mut out = [0u64; 5];
        // SAFETY: First 4 `u64` elements (32 bytes) are valid for unaligned 256-bit load/store.
        unsafe {
            let va = _mm256_loadu_si256(a.as_ptr() as *const __m256i);
            let vb = _mm256_loadu_si256(b.as_ptr() as *const __m256i);
            _mm256_storeu_si256(out.as_mut_ptr() as *mut __m256i, _mm256_add_epi64(va, vb));
        }
        out[4] = a[4] + b[4];
        out
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    pub unsafe fn sub_limbs_5_biased_avx2(a: [u64; 5], bias: [u64; 5], b: [u64; 5]) -> [u64; 5] {
        let mut out = [0u64; 5];
        // SAFETY: First 4 `u64` elements (32 bytes) are valid for unaligned 256-bit load/store.
        unsafe {
            let va = _mm256_loadu_si256(a.as_ptr() as *const __m256i);
            let vp = _mm256_loadu_si256(bias.as_ptr() as *const __m256i);
            let vb = _mm256_loadu_si256(b.as_ptr() as *const __m256i);
            let res = _mm256_sub_epi64(_mm256_add_epi64(va, vp), vb);
            _mm256_storeu_si256(out.as_mut_ptr() as *mut __m256i, res);
        }
        out[4] = (a[4] + bias[4]) - b[4];
        out
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    pub unsafe fn add_limbs_5_sse2(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
        let mut out = [0u64; 5];
        // SAFETY: Pairs `[0..2]` and `[2..4]` are valid 128-bit unaligned loads/stores.
        unsafe {
            let a01 = _mm_loadu_si128(a.as_ptr() as *const __m128i);
            let b01 = _mm_loadu_si128(b.as_ptr() as *const __m128i);
            _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, _mm_add_epi64(a01, b01));

            let a23 = _mm_loadu_si128(a.as_ptr().add(2) as *const __m128i);
            let b23 = _mm_loadu_si128(b.as_ptr().add(2) as *const __m128i);
            _mm_storeu_si128(
                out.as_mut_ptr().add(2) as *mut __m128i,
                _mm_add_epi64(a23, b23),
            );
        }
        out[4] = a[4] + b[4];
        out
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    pub unsafe fn sub_limbs_5_biased_sse2(a: [u64; 5], bias: [u64; 5], b: [u64; 5]) -> [u64; 5] {
        let mut out = [0u64; 5];
        // SAFETY: Pairs `[0..2]` and `[2..4]` are valid 128-bit unaligned loads/stores.
        unsafe {
            let a01 = _mm_loadu_si128(a.as_ptr() as *const __m128i);
            let p01 = _mm_loadu_si128(bias.as_ptr() as *const __m128i);
            let b01 = _mm_loadu_si128(b.as_ptr() as *const __m128i);
            _mm_storeu_si128(
                out.as_mut_ptr() as *mut __m128i,
                _mm_sub_epi64(_mm_add_epi64(a01, p01), b01),
            );

            let a23 = _mm_loadu_si128(a.as_ptr().add(2) as *const __m128i);
            let p23 = _mm_loadu_si128(bias.as_ptr().add(2) as *const __m128i);
            let b23 = _mm_loadu_si128(b.as_ptr().add(2) as *const __m128i);
            _mm_storeu_si128(
                out.as_mut_ptr().add(2) as *mut __m128i,
                _mm_sub_epi64(_mm_add_epi64(a23, p23), b23),
            );
        }
        out[4] = (a[4] + bias[4]) - b[4];
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simd_matches_scalar_for_active_cpu() {
        let backend = active_backend();
        assert!(!backend.is_empty());

        let a = [101u64, 202, 303, 404, 505];
        let b = [11u64, 22, 33, 44, 55];
        let bias = [1000u64, 2000, 3000, 4000, 5000];

        assert_eq!(add_limbs_5(a, b), scalar::add_limbs_5(a, b));
        assert_eq!(
            sub_limbs_5_biased(a, bias, b),
            scalar::sub_limbs_5_biased(a, bias, b)
        );

        // Randomized + carry-boundary property checks
        const MASK51: u64 = (1u64 << 51) - 1;
        const BIAS: [u64; 5] = [
            (1u64 << 52) - 38,
            (1u64 << 52) - 2,
            (1u64 << 52) - 2,
            (1u64 << 52) - 2,
            (1u64 << 52) - 2,
        ];
        let boundary_vals = [0u64, 1, MASK51 - 1, MASK51, MASK51 + 1, (1u64 << 52) - 38];
        let mut state: u64 = 0x123456789abcdef0;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for iter in 0..512 {
            let mut x = [0u64; 5];
            let mut y = [0u64; 5];
            for i in 0..5 {
                x[i] = if iter < boundary_vals.len() {
                    boundary_vals[iter]
                } else {
                    next_u64() & MASK51
                };
                y[i] = next_u64() & MASK51;
            }
            assert_eq!(add_limbs_5(x, y), scalar::add_limbs_5(x, y));
            assert_eq!(
                sub_limbs_5_biased(x, BIAS, y),
                scalar::sub_limbs_5_biased(x, BIAS, y)
            );
        }
    }
}
