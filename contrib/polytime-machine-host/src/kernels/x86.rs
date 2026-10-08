//! AVX-512 lanes: sixteen binary32 values per register, read from and
//! written to every direct encoding with the reference's exact codecs, the
//! sixteen-by-sixteen word transpose the column-major products stand on, and
//! the binary32 exponential of the math module over eight binary64 lanes.

use ::core::arch::x86_64::*;
use ::std::sync::OnceLock;
use std::prelude::rust_2024::*;

use ::wasm_direct_core::math::kernel::code;

/// Whether this host runs the AVX-512 roads: F, BW, VL and DQ.
pub(crate) fn detected() -> bool {
    static HELD: OnceLock<bool> = OnceLock::new();
    *HELD.get_or_init(|| {
        ::std::is_x86_feature_detected!("avx512f")
            && ::std::is_x86_feature_detected!("avx512bw")
            && ::std::is_x86_feature_detected!("avx512vl")
            && ::std::is_x86_feature_detected!("avx512dq")
            && ::std::is_x86_feature_detected!("f16c")
    })
}

/// The mask of the first `count` of sixteen lanes.
#[inline(always)]
pub(crate) fn lanes(count: usize) -> u16 {
    if count >= 16 {
        u16::MAX
    } else {
        ((1_u32 << count) - 1) as u16
    }
}

/// Widens sixteen bfloat16 words exactly.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
#[inline]
pub(crate) unsafe fn widen_brain(raw: __m256i) -> __m512 {
    _mm512_castsi512_ps(_mm512_slli_epi32::<16>(_mm512_cvtepu16_epi32(raw)))
}

/// Widens sixteen binary16 words exactly, keeping a NaN's payload unquieted
/// as `half_to_single` does.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
#[inline]
pub(crate) unsafe fn widen_half(raw: __m256i) -> __m512 {
    let converted = _mm512_cvtph_ps(raw);
    let wide = _mm512_cvtepu16_epi32(raw);
    let exponent = _mm512_and_si512(wide, _mm512_set1_epi32(0x7c00));
    let mantissa = _mm512_and_si512(wide, _mm512_set1_epi32(0x03ff));
    let nan = _mm512_cmpeq_epi32_mask(exponent, _mm512_set1_epi32(0x7c00))
        & _mm512_cmpneq_epi32_mask(mantissa, _mm512_setzero_si512());
    if nan == 0 {
        return converted;
    }
    let sign = _mm512_slli_epi32::<16>(_mm512_and_si512(
        wide,
        _mm512_set1_epi32(0x8000),
    ));
    let payload = _mm512_or_si512(
        _mm512_or_si512(sign, _mm512_set1_epi32(0x7f80_0000)),
        _mm512_slli_epi32::<13>(mantissa),
    );
    _mm512_mask_blend_ps(nan, converted, _mm512_castsi512_ps(payload))
}

/// Narrows sixteen binary32 values to bfloat16 words as `single_to_brain`.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
#[inline]
pub(crate) unsafe fn narrow_brain(value: __m512) -> __m256i {
    let bits = _mm512_castps_si512(value);
    let odd =
        _mm512_and_si512(_mm512_srli_epi32::<16>(bits), _mm512_set1_epi32(1));
    let rounded = _mm512_srli_epi32::<16>(_mm512_add_epi32(
        bits,
        _mm512_add_epi32(odd, _mm512_set1_epi32(0x7fff)),
    ));
    let nan = _mm512_cmp_ps_mask::<_CMP_UNORD_Q>(value, value);
    _mm512_cvtepi32_epi16(_mm512_mask_blend_epi32(
        nan,
        rounded,
        _mm512_set1_epi32(0x7fc0),
    ))
}

/// Narrows sixteen binary32 values to binary16 words as `single_to_half`.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
#[inline]
pub(crate) unsafe fn narrow_half(value: __m512) -> __m256i {
    let converted = _mm512_cvtps_ph::<
        { _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC },
    >(value);
    let nan = _mm512_cmp_ps_mask::<_CMP_UNORD_Q>(value, value);
    if nan == 0 {
        return converted;
    }
    let bits = _mm512_castps_si512(value);
    let sign = _mm512_and_si512(
        _mm512_srli_epi32::<16>(bits),
        _mm512_set1_epi32(0x8000),
    );
    let quiet =
        _mm512_cvtepi32_epi16(_mm512_or_si512(sign, _mm512_set1_epi32(0x7e00)));
    _mm256_mask_blend_epi16(nan, converted, quiet)
}

/// Reads up to sixteen consecutive elements of a direct encoding as
/// binary32 lanes; lanes past `mask` hold zero and read nothing.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
#[inline]
pub(crate) unsafe fn load(code: u64, at: *const u8, mask: u16) -> __m512 {
    match code {
        code::F32 => _mm512_maskz_loadu_ps(mask, at.cast()),
        code::BF16 => widen_brain(_mm256_maskz_loadu_epi16(mask, at.cast())),
        _ => widen_half(_mm256_maskz_loadu_epi16(mask, at.cast())),
    }
}

/// Writes the lanes `mask` names into consecutive elements of a direct
/// encoding.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
#[inline]
pub(crate) unsafe fn store(code: u64, at: *mut u8, mask: u16, value: __m512) {
    match code {
        code::F32 => _mm512_mask_storeu_ps(at.cast(), mask, value),
        code::BF16 => {
            _mm256_mask_storeu_epi16(at.cast(), mask, narrow_brain(value))
        }
        _ => _mm256_mask_storeu_epi16(at.cast(), mask, narrow_half(value)),
    }
}

/// Reads `count` elements `stride` apart as binary32 lanes.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
#[inline]
pub(crate) unsafe fn gather(
    code: u64,
    base: *const u8,
    offset: isize,
    stride: isize,
    count: usize,
) -> __m512 {
    if stride == 1 {
        return load(
            code,
            base.offset(offset * crate::kernels::element::size(code) as isize),
            lanes(count),
        );
    }
    let mut held = [0.0_f32; 16];
    for (lane, slot) in held.iter_mut().enumerate().take(count) {
        *slot = crate::kernels::element::get32(
            code,
            base,
            offset + lane as isize * stride,
        );
    }
    _mm512_loadu_ps(held.as_ptr())
}

/// Writes `count` lanes into elements `stride` apart.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
#[inline]
pub(crate) unsafe fn scatter(
    code: u64,
    base: *mut u8,
    offset: isize,
    stride: isize,
    count: usize,
    value: __m512,
) {
    if stride == 1 {
        store(
            code,
            base.offset(offset * crate::kernels::element::size(code) as isize),
            lanes(count),
            value,
        );
        return;
    }
    let mut held = [0.0_f32; 16];
    _mm512_storeu_ps(held.as_mut_ptr(), value);
    for (lane, slot) in held.iter().enumerate().take(count) {
        crate::kernels::element::put32(
            code,
            base,
            offset + lane as isize * stride,
            *slot,
        );
    }
}

/// Transposes sixteen rows of sixteen 32-bit words in place: afterwards
/// `rows[j]` holds word `j` of every former row, row `i` in lane `i`.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
#[inline]
pub(crate) unsafe fn transpose(rows: &mut [__m512i; 16]) {
    let mut a = [_mm512_setzero_si512(); 16];
    for pair in 0..8 {
        a[2 * pair] = _mm512_unpacklo_epi32(rows[2 * pair], rows[2 * pair + 1]);
        a[2 * pair + 1] =
            _mm512_unpackhi_epi32(rows[2 * pair], rows[2 * pair + 1]);
    }
    let mut b = [_mm512_setzero_si512(); 16];
    for quad in 0..4 {
        let q = 4 * quad;
        b[q] = _mm512_unpacklo_epi64(a[q], a[q + 2]);
        b[q + 1] = _mm512_unpackhi_epi64(a[q], a[q + 2]);
        b[q + 2] = _mm512_unpacklo_epi64(a[q + 1], a[q + 3]);
        b[q + 3] = _mm512_unpackhi_epi64(a[q + 1], a[q + 3]);
    }
    for column in 0..4 {
        let (x0, x1, x2, x3) =
            (b[column], b[4 + column], b[8 + column], b[12 + column]);
        let p0 = _mm512_shuffle_i32x4::<0x44>(x0, x1);
        let p1 = _mm512_shuffle_i32x4::<0xee>(x0, x1);
        let p2 = _mm512_shuffle_i32x4::<0x44>(x2, x3);
        let p3 = _mm512_shuffle_i32x4::<0xee>(x2, x3);
        rows[column] = _mm512_shuffle_i32x4::<0x88>(p0, p2);
        rows[4 + column] = _mm512_shuffle_i32x4::<0xdd>(p0, p2);
        rows[8 + column] = _mm512_shuffle_i32x4::<0x88>(p1, p3);
        rows[12 + column] = _mm512_shuffle_i32x4::<0xdd>(p1, p3);
    }
}

/// `exponential` of the math module over eight binary32 values: the same
/// binary64 range reduction and the same eighteen-term series, each
/// operation the scalar body performs performed once per lane.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
#[inline]
pub(crate) unsafe fn exp8(value: __m256) -> __m256 {
    let value = _mm512_cvtps_pd(value);
    let scaled =
        _mm512_mul_pd(value, _mm512_set1_pd(::core::f64::consts::LOG2_E));
    let negative =
        _mm512_cmp_pd_mask::<_CMP_LT_OQ>(scaled, _mm512_setzero_pd());
    let half = _mm512_mask_blend_pd(
        negative,
        _mm512_set1_pd(0.5),
        _mm512_set1_pd(-0.5),
    );
    let exponent = _mm512_cvttpd_epi32(_mm512_add_pd(scaled, half));
    let reduced = _mm512_sub_pd(
        value,
        _mm512_mul_pd(
            _mm512_cvtepi32_pd(exponent),
            _mm512_set1_pd(::core::f64::consts::LN_2),
        ),
    );
    let mut term = _mm512_set1_pd(1.0);
    let mut sum = _mm512_set1_pd(1.0);
    macro_rules! step {
        (divide $index:expr) => {
            term = _mm512_mul_pd(
                term,
                _mm512_div_pd(reduced, _mm512_set1_pd($index)),
            );
            sum = _mm512_add_pd(sum, term);
        };
        // A division by a power of two and the product with its inverse
        // round the same real value, so they answer the same bits.
        (scale $inverse:expr) => {
            term = _mm512_mul_pd(
                term,
                _mm512_mul_pd(reduced, _mm512_set1_pd($inverse)),
            );
            sum = _mm512_add_pd(sum, term);
        };
    }
    step!(scale 1.0);
    step!(scale 0.5);
    step!(divide 3.0);
    step!(scale 0.25);
    step!(divide 5.0);
    step!(divide 6.0);
    step!(divide 7.0);
    step!(scale 0.125);
    step!(divide 9.0);
    step!(divide 10.0);
    step!(divide 11.0);
    step!(divide 12.0);
    step!(divide 13.0);
    step!(divide 14.0);
    step!(divide 15.0);
    step!(scale 0.0625);
    step!(divide 17.0);
    step!(divide 18.0);
    let biased = _mm512_cvtepi32_epi64(_mm256_add_epi32(
        exponent,
        _mm256_set1_epi32(1023),
    ));
    let scale = _mm512_castsi512_pd(_mm512_slli_epi64::<52>(biased));
    let mut answer = _mm512_mul_pd(sum, scale);
    let nan = _mm512_cmp_pd_mask::<_CMP_UNORD_Q>(value, value);
    let upper = _mm512_cmp_pd_mask::<_CMP_GT_OQ>(value, _mm512_set1_pd(90.0));
    let lower = _mm512_cmp_pd_mask::<_CMP_LT_OQ>(value, _mm512_set1_pd(-105.0));
    answer = _mm512_mask_blend_pd(nan, answer, value);
    answer = _mm512_mask_blend_pd(upper, answer, _mm512_set1_pd(f64::INFINITY));
    answer = _mm512_mask_blend_pd(lower, answer, _mm512_setzero_pd());
    _mm512_cvtpd_ps(answer)
}

/// `exponential` over sixteen binary32 lanes.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512dq,f16c")]
#[inline]
pub(crate) unsafe fn exp16(value: __m512) -> __m512 {
    let low = exp8(_mm512_castps512_ps256(value));
    let high = exp8(_mm512_extractf32x8_ps::<1>(value));
    _mm512_insertf32x8::<1>(_mm512_castps256_ps512(low), high)
}
