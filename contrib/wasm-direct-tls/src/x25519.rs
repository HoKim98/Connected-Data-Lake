//! Curve25519 scalar multiplication.
//!
//! The guest carries its own portable scalar multiplication and takes its
//! entropy from the runtime, so the same code runs on every guest target.

/// A field element in radix 2^51.
type Element = [u64; 5];

const MASK: u64 = (1 << 51) - 1;

const ZERO: Element = [0; 5];
const ONE: Element = [1, 0, 0, 0, 0];

/// The length of a scalar and of a u-coordinate.
pub const LEN: usize = 32;

/// Adds two field elements.
#[inline]
fn add(f: &Element, g: &Element) -> Element {
    let mut h = ZERO;
    let mut i = 0;
    while i < 5 {
        h[i] = f[i] + g[i];
        i += 1;
    }
    h
}

/// Subtracts a field element from another.
#[inline]
fn sub(f: &Element, g: &Element) -> Element {
    // NOTE: `2 * p` keeps every limb positive before the borrow is resolved.
    let mut h = [
        f[0] + 0xf_ffff_ffff_ffda,
        f[1] + 0xf_ffff_ffff_fffe,
        f[2] + 0xf_ffff_ffff_fffe,
        f[3] + 0xf_ffff_ffff_fffe,
        f[4] + 0xf_ffff_ffff_fffe,
    ];
    let mut i = 0;
    while i < 5 {
        h[i] -= g[i];
        i += 1;
    }
    reduce(h)
}

/// Propagates the carries of a loosely reduced element.
#[inline]
fn reduce(f: Element) -> Element {
    let mut h = f;
    h[1] += h[0] >> 51;
    h[0] &= MASK;
    h[2] += h[1] >> 51;
    h[1] &= MASK;
    h[3] += h[2] >> 51;
    h[2] &= MASK;
    h[4] += h[3] >> 51;
    h[3] &= MASK;
    h[0] += (h[4] >> 51) * 19;
    h[4] &= MASK;
    h[1] += h[0] >> 51;
    h[0] &= MASK;
    h
}

/// Multiplies two field elements.
fn mul(f: &Element, g: &Element) -> Element {
    let a = |i: usize| u128::from(f[i]);
    let b = |i: usize| u128::from(g[i]);
    let c = |i: usize| 19 * u128::from(g[i]);

    let t = [
        a(0) * b(0) + a(1) * c(4) + a(2) * c(3) + a(3) * c(2) + a(4) * c(1),
        a(0) * b(1) + a(1) * b(0) + a(2) * c(4) + a(3) * c(3) + a(4) * c(2),
        a(0) * b(2) + a(1) * b(1) + a(2) * b(0) + a(3) * c(4) + a(4) * c(3),
        a(0) * b(3) + a(1) * b(2) + a(2) * b(1) + a(3) * b(0) + a(4) * c(4),
        a(0) * b(4) + a(1) * b(3) + a(2) * b(2) + a(3) * b(1) + a(4) * b(0),
    ];
    carry(t)
}

/// The low 51 bits of a wide limb.
#[inline]
fn low(value: u128) -> u64 {
    u64::try_from(value & u128::from(MASK)).unwrap_or_default()
}

/// Propagates the carries of a wide product.
#[inline]
fn carry(t: [u128; 5]) -> Element {
    let mut t = t;
    let mut h = ZERO;
    let mut i = 0;
    while i < 4 {
        h[i] = low(t[i]);
        t[i + 1] += t[i] >> 51;
        i += 1;
    }
    h[4] = low(t[4]);
    h[0] += u64::try_from(t[4] >> 51).unwrap_or(u64::MAX) * 19;
    h[1] += h[0] >> 51;
    h[0] &= MASK;
    h
}

/// Squares a field element.
#[inline]
fn square(f: &Element) -> Element {
    mul(f, f)
}

/// Squares a field element the given number of times.
fn square_many(f: &Element, count: u32) -> Element {
    let mut h = *f;
    let mut i = 0;
    while i < count {
        h = square(&h);
        i += 1;
    }
    h
}

/// Multiplies a field element by the curve constant `a24`.
#[inline]
fn mul121666(f: &Element) -> Element {
    let t = [
        u128::from(f[0]) * 121_666,
        u128::from(f[1]) * 121_666,
        u128::from(f[2]) * 121_666,
        u128::from(f[3]) * 121_666,
        u128::from(f[4]) * 121_666,
    ];
    carry(t)
}

/// Inverts a field element by raising it to `p - 2`.
fn invert(f: &Element) -> Element {
    let z2 = square(f);
    let z9 = mul(&square_many(&z2, 2), f);
    let z11 = mul(&z9, &z2);
    let z2_5_0 = mul(&square(&z11), &z9);
    let z2_10_0 = mul(&square_many(&z2_5_0, 5), &z2_5_0);
    let z2_20_0 = mul(&square_many(&z2_10_0, 10), &z2_10_0);
    let z2_40_0 = mul(&square_many(&z2_20_0, 20), &z2_20_0);
    let z2_50_0 = mul(&square_many(&z2_40_0, 10), &z2_10_0);
    let z2_100_0 = mul(&square_many(&z2_50_0, 50), &z2_50_0);
    let z2_200_0 = mul(&square_many(&z2_100_0, 100), &z2_100_0);
    let z2_250_0 = mul(&square_many(&z2_200_0, 50), &z2_50_0);
    mul(&square_many(&z2_250_0, 5), &z11)
}

/// Swaps two field elements when the mask is set.
#[inline]
fn swap(mask: u64, f: &mut Element, g: &mut Element) {
    let mask = 0_u64.wrapping_sub(mask);
    let mut i = 0;
    while i < 5 {
        let difference = mask & (f[i] ^ g[i]);
        f[i] ^= difference;
        g[i] ^= difference;
        i += 1;
    }
}

/// Reads a u-coordinate, clearing bit 255.
fn from_bytes(bytes: &[u8; LEN]) -> Element {
    let word = |i: usize| {
        let mut value = 0_u64;
        let mut j = 0;
        while j < 8 {
            value |= u64::from(bytes[i + j]) << (8 * j);
            j += 1;
        }
        value
    };
    [
        word(0) & MASK,
        (word(6) >> 3) & MASK,
        (word(12) >> 6) & MASK,
        (word(19) >> 1) & MASK,
        (word(24) >> 12) & MASK,
    ]
}

/// Writes a fully reduced u-coordinate.
fn to_bytes(f: &Element) -> [u8; LEN] {
    let mut h = reduce(reduce(*f));

    // NOTE: The value is in `[0, 2^255)`. Adding `19` and then `2^255 - 19`
    // leaves the canonical representative in the low 255 bits for every value
    // in that range.
    h[0] += 19;
    h = reduce(h);
    h[0] += 0x8_0000_0000_0000 - 19;
    let mut i = 1;
    while i < 5 {
        h[i] += 0x8_0000_0000_0000 - 1;
        i += 1;
    }
    h[1] += h[0] >> 51;
    h[0] &= MASK;
    h[2] += h[1] >> 51;
    h[1] &= MASK;
    h[3] += h[2] >> 51;
    h[2] &= MASK;
    h[4] += h[3] >> 51;
    h[3] &= MASK;
    h[4] &= MASK;

    let mut bytes = [0; LEN];
    let mut i = 0;
    while i < LEN {
        let bit = i * 8;
        let limb = bit / 51;
        let shift = bit % 51;
        let mut value = h[limb] >> shift;
        if shift > 43 && limb < 4 {
            value |= h[limb + 1] << (51 - shift);
        }
        bytes[i] = u8::try_from(value & 0xff).unwrap_or_default();
        i += 1;
    }
    bytes
}

/// Multiplies a u-coordinate by a clamped scalar.
pub fn scalar_mul(scalar: &[u8; LEN], point: &[u8; LEN]) -> [u8; LEN] {
    let mut clamped = *scalar;
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;

    let x1 = from_bytes(point);
    let mut x2 = ONE;
    let mut z2 = ZERO;
    let mut x3 = x1;
    let mut z3 = ONE;
    let mut swapped = 0;

    let mut position = 254;
    loop {
        let bit = u64::from((clamped[position / 8] >> (position % 8)) & 1);
        swap(swapped ^ bit, &mut x2, &mut x3);
        swap(swapped ^ bit, &mut z2, &mut z3);
        swapped = bit;

        let a = add(&x2, &z2);
        let b = sub(&x2, &z2);
        let c = add(&x3, &z3);
        let d = sub(&x3, &z3);
        let da = mul(&d, &a);
        let cb = mul(&c, &b);
        let aa = square(&a);
        let bb = square(&b);
        let e = sub(&aa, &bb);

        x3 = square(&add(&da, &cb));
        z3 = mul(&x1, &square(&sub(&da, &cb)));
        x2 = mul(&aa, &bb);
        z2 = mul(&e, &add(&bb, &mul121666(&e)));

        if position == 0 {
            break;
        }
        position -= 1;
    }
    swap(swapped, &mut x2, &mut x3);
    swap(swapped, &mut z2, &mut z3);

    to_bytes(&mul(&x2, &invert(&z2)))
}

/// Derives the public u-coordinate of a scalar.
#[inline]
pub fn public_key(scalar: &[u8; LEN]) -> [u8; LEN] {
    const BASE: [u8; LEN] = {
        let mut base = [0; LEN];
        base[0] = 9;
        base
    };
    scalar_mul(scalar, &BASE)
}

/// Returns `true` when every byte of a shared secret is zero.
#[inline]
pub fn is_zero(secret: &[u8; LEN]) -> bool {
    let mut accumulator = 0;
    let mut i = 0;
    while i < LEN {
        accumulator |= secret[i];
        i += 1;
    }
    accumulator == 0
}
