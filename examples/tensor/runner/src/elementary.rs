//! Independent numerical checks for portable decoder arithmetic.
#![no_std]
#![feature(specialization, core_intrinsics)]
#![expect(incomplete_features, reason = "tensor specialization")]
#![expect(internal_features, reason = "independent numerical reference")]
#[path = "../../../../crates/wasm-direct-core/src/math/mod.rs"]
pub mod math;
use math::{decoder::Math, elementary::Portable};

fn close(actual: f32, expected: f32) {
    if expected.is_nan() {
        assert!(actual.is_nan());
    } else if expected.is_infinite() || expected == 0.0 {
        assert_eq!(actual.to_bits(), expected.to_bits());
    } else {
        assert_eq!(actual.is_sign_negative(), expected.is_sign_negative());
        assert!(
            actual.to_bits().abs_diff(expected.to_bits()) <= 2,
            "actual={actual:?}, expected={expected:?}"
        );
    }
}

#[test]
fn special_values() {
    for value in [
        0.0,
        -0.0,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::NAN,
        f32::MIN_POSITIVE,
        f32::from_bits(1),
        f32::MAX,
        -f32::MAX,
    ] {
        close(Portable.exp(value), core::intrinsics::expf32(value));
        close(Portable.sqrt(value), core::intrinsics::sqrtf32(value));
        let (sine, cosine) = Portable.sin_cos(value);
        close(sine, core::intrinsics::sinf32(value));
        close(cosine, core::intrinsics::cosf32(value));
        for exponent in [
            0.0,
            -0.0,
            1.0,
            -1.0,
            2.0,
            3.0,
            0.5,
            -0.5,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NAN,
        ] {
            close(
                Portable.pow(value, exponent),
                core::intrinsics::powf32(value, exponent),
            );
        }
    }
}

#[test]
fn finite_bit_patterns() {
    let mut bits = 0x1234_5678u32;
    for _ in 0..1_000_000 {
        bits ^= bits << 13;
        bits ^= bits >> 17;
        bits ^= bits << 5;
        let value = f32::from_bits(bits);
        if !value.is_finite() {
            continue;
        }
        close(Portable.exp(value), core::intrinsics::expf32(value));
        close(
            Portable.sqrt(value.abs()),
            core::intrinsics::sqrtf32(value.abs()),
        );
        let (sine, cosine) = Portable.sin_cos(value);
        close(sine, core::intrinsics::sinf32(value));
        close(cosine, core::intrinsics::cosf32(value));
        let exponent =
            ((bits.rotate_left(11) as i32) as f64 / 134_217_728.0) as f32;
        close(
            Portable.pow(value.abs(), exponent),
            core::intrinsics::powf32(value.abs(), exponent),
        );
    }
}
