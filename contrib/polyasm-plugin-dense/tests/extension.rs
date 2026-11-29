#![feature(adt_const_params)]

use ::core::{array::from_fn, str::FromStr};
use ::polyasm_plugin_dense::consts::FOLDED;
use ::polyasm_plugin_dense::{
    Broadcasts, Copies, Fills, Folds, Integral, Maps, Name, Normalizes,
    Operand, Products, Puts, Selects, Takes, Zips,
    consts::{
        Binary, Code, Fold, Layer, NAMESPACE, Pairing, RANK, Rounding, Softmax,
        Status, Summation, Unary, Width,
    },
};
#[cfg(feature = "alloc")]
use ::polyasm_plugin_dense::{Cats, Layers, Layout, consts::Pooling};
use ::polyasm_plugin_math::Tolerance;
use ::polyasm_plugin_matrix::Sum;
use ::polyasm_plugin_vector::{F32x16, Fused, Map, Name as VectorName};

/// The operand at `address` over `extents` with `strides`.
fn operand(
    address: usize,
    encoding: Code,
    extents: &[usize],
    strides: &[isize],
) -> Operand {
    let mut operand = Operand {
        address: u64::try_from(address).unwrap_or_default(),
        encoding,
        rank: extents.len(),
        extents: [1; RANK],
        strides: [0; RANK],
    };
    operand.extents[..extents.len()].copy_from_slice(extents);
    operand.strides[..strides.len()].copy_from_slice(strides);
    operand
}

/// The BF16 bits of a value BF16 holds exactly.
fn brain(value: f32) -> u16 {
    u16::try_from(value.to_bits() >> 16).unwrap_or_default()
}

/// The linear layer `x · weightᵀ + bias` over BF16 rows and over binary32
/// rows on the panel road, into binary64 on the general road, the product
/// of integers on the exact road, and extents that disagree.
#[test]
fn test_gemm() {
    let x = [1.0_f32, 2.0, 3.0, 4.0, -1.0, 0.5, 2.0, -2.0];
    let weight = [
        1.0_f32, 0.0, -1.0, 2.0, 0.5, 0.25, 1.0, 1.0, 3.0, 1.0, 1.0, 0.0,
    ];
    let bias = [0.5_f32, -1.0, 2.0];
    let expected = [6.5_f32, 7.0, 10.0, -6.5, -1.375, 1.5];
    let (xs, ws) = (x.map(brain), weight.map(brain));
    let bias = Some(operand(
        bias.as_ptr().expose_provenance(),
        Code::F32,
        &[3],
        &[1],
    ));
    let product = |y: Operand, encoding: Code, [x, w]: [usize; 2]| {
        let a = operand(x, encoding, &[2, 4], &[4, 1]);
        Products::<{ Summation::Single }>::gemm(
            y,
            a,
            operand(w, encoding, &[4, 3], &[1, 4]),
            bias,
            1.0,
        )
    };
    for (encoding, x, w) in [
        (
            Code::Bf16,
            xs.as_ptr().expose_provenance(),
            ws.as_ptr().expose_provenance(),
        ),
        (
            Code::F32,
            x.as_ptr().expose_provenance(),
            weight.as_ptr().expose_provenance(),
        ),
    ] {
        let mut y = [0.0_f32; 6];
        let out = operand(
            y.as_mut_ptr().expose_provenance(),
            Code::F32,
            &[2, 3],
            &[3, 1],
        );
        assert_eq!(product(out, encoding, [x, w]), Status::Done);
        assert_eq!(y, expected);
    }
    let mut y = [0.0_f64; 6];
    let out = operand(
        y.as_mut_ptr().expose_provenance(),
        Code::F64,
        &[2, 3],
        &[3, 1],
    );
    let pair = [
        x.as_ptr().expose_provenance(),
        weight.as_ptr().expose_provenance(),
    ];
    let a = operand(pair[0], Code::F32, &[2, 4], &[4, 1]);
    let w = operand(pair[1], Code::F32, &[4, 3], &[1, 4]);
    assert_eq!(
        Products::<{ Summation::Double }>::gemm(out, a, w, bias, 1.0),
        Status::Done
    );
    assert_eq!(y, expected.map(f64::from));
    let (a, b, mut c) = ([1_i32, 2, 3, 4], [5_i32, 6, 7, 8], [0_i32; 4]);
    let [a, b] = [
        a.as_ptr().expose_provenance(),
        b.as_ptr().expose_provenance(),
    ]
    .map(|at| operand(at, Code::I32, &[2, 2], &[2, 1]));
    let y = operand(
        c.as_mut_ptr().expose_provenance(),
        Code::I32,
        &[2, 2],
        &[2, 1],
    );
    assert_eq!(
        Products::<{ Summation::Single }>::gemm(y, a, b, None, 1.0),
        Status::Done
    );
    assert_eq!(c, [19, 22, 43, 50]);
    let short = Operand {
        extents: [3, 2, 1, 1, 1, 1],
        ..b
    };
    assert_eq!(
        Products::<{ Summation::Single }>::gemm(y, a, short, None, 1.0),
        Status::Shape
    );
    assert_eq!(NAMESPACE.parse::<Name>(), Err(()));
    assert_eq!(Name::from_str("gemm_single"), Ok(Name::Gemm(Width::Single)));
    assert_eq!(Name::from_str("gemm_paired"), Ok(Name::GemmPaired));
    assert_eq!(
        Name::from_str("map_exp_double"),
        Ok(Name::Map(Unary::Exp, Width::Double))
    );
    assert_eq!(
        Name::from_str("fold_sum_single"),
        Ok(Name::Fold(Fold::Sum, Width::Single))
    );
    assert_eq!(Name::from_str("cat"), Ok(Name::Cat));
    assert_eq!(
        Name::from_str("rotary_heads_interleaved"),
        Ok(Name::Layer(Layer::RotaryHeads(Pairing::Interleaved)))
    );
    assert_eq!(Name::from_str("rotary"), Err(()));
}

/// The folds of the decoder normalization over the innermost axis of BF16
/// rows on the row road (rows of `x` along their elements) and on the
/// element road (a column stride of two), into binary32: both answer the
/// same bits.
#[test]
fn test_fold() {
    let (rows, width) = (3_usize, 37_usize);
    let values = |at: usize| f32::from(u8::try_from(at % 23).unwrap_or(0));
    let held = |at: usize| brain(values(at) * 0.37 - 3.0);
    let along: Vec<u16> = (0..rows * width).map(held).collect();
    let spread: Vec<u16> =
        (0..2 * rows * width).map(|at| held(at / 2)).collect();
    let folds: [fn(Operand, Operand) -> Status; 7] = [
        |y, x| Folds::<{ Fold::Sum }, { Width::Single }>::fold(y, x, 0b10),
        |y, x| Folds::<{ Fold::Mean }, { Width::Single }>::fold(y, x, 0b10),
        |y, x| {
            Folds::<{ Fold::SumSquares }, { Width::Single }>::fold(y, x, 0b10)
        },
        |y, x| Folds::<{ Fold::Max }, { Width::Single }>::fold(y, x, 0b10),
        |y, x| Folds::<{ Fold::Min }, { Width::Single }>::fold(y, x, 0b10),
        |y, x| Folds::<{ Fold::ArgMax }, { Width::Single }>::fold(y, x, 0b10),
        |y, x| Folds::<{ Fold::ArgMin }, { Width::Single }>::fold(y, x, 0b10),
    ];
    for folded in folds {
        let mut ys = [[0.0_f32; 3]; 2];
        for (y, (x, stride)) in
            ys.iter_mut().zip([(&along, 1_isize), (&spread, 2)])
        {
            let at = x.as_ptr().expose_provenance();
            let x =
                operand(at, Code::Bf16, &[rows, width], &[37 * stride, stride]);
            let out = y.as_mut_ptr().expose_provenance();
            let to = operand(out, Code::F32, &[rows, 1], &[1, 1]);
            assert_eq!(folded(to, x), Status::Done);
        }
        assert_eq!(ys[0].map(f32::to_bits), ys[1].map(f32::to_bits));
        assert!(ys[0].iter().any(|&cell| cell != 0.0));
    }
}

/// The sum of the chunk road over the words `x`: each word in the width of
/// its sum through `wide`, in chunks of `FOLDED` on the bound of a line, each
/// chunk summed through the sum of the matrix set, the sums added in order.
fn chunked<W: Copy, T: Copy + Default + ::core::ops::Add<Output = T>>(
    x: &[W],
    wide: impl Fn(W) -> T,
) -> T
where
    T: Sum<{ Tolerance::Exact }>,
{
    #[repr(C, align(64))]
    struct Line<T>([T; FOLDED]);
    let mut held = Line([T::default(); FOLDED]);
    let mut sum = T::default();
    for words in x.chunks(FOLDED) {
        let part = &mut held.0[..words.len()];
        for (to, &word) in part.iter_mut().zip(words) {
            *to = wide(word);
        }
        sum = sum + <T as Sum<{ Tolerance::Exact }>>::sum(part);
    }
    sum
}

/// The sums of a rank-four hypercube of edge `edge` at `x`, read with its
/// axes reversed, at the width `WIDTH` into one element of `encoding`: on the
/// whole road (every axis folded) and on the element road (the same view
/// under an outer axis of one left unfolded).
fn wholes<const WIDTH: Width, T: Copy + Default>(
    x: &[T],
    encoding: Code,
    edge: usize,
) -> [T; 2] {
    let step = isize::try_from(edge).unwrap_or(1);
    let strides = [1, step, step * step, step * step * step];
    let at = x.as_ptr().expose_provenance();
    let mut ys = [T::default(); 2];
    let out = ys.as_mut_ptr().expose_provenance();
    let whole = operand(at, encoding, &[edge; 4], &strides);
    let outer = [0, strides[0], strides[1], strides[2], strides[3]];
    let element = operand(at, encoding, &[1, edge, edge, edge, edge], &outer);
    let to = operand(out, encoding, &[1; 4], &[0; 4]);
    let beside = operand(out + size_of::<T>(), encoding, &[1; 5], &[0; 5]);
    assert_eq!(
        Folds::<{ Fold::Sum }, WIDTH>::fold(to, whole, 0b1111),
        Status::Done
    );
    assert_eq!(
        Folds::<{ Fold::Sum }, WIDTH>::fold(beside, element, 0b1_1110),
        Status::Done
    );
    ys
}

/// The sum of every element of a hypercube read with its axes reversed, over
/// binary32 and 32-bit words at the single width and binary64 and 64-bit
/// words at the double width, from full-range bits and from bits of sizes
/// whose sums stay finite: the floats answer the bits of the sum of the
/// matrix set over their block, the words the bits of the element road, a
/// not-a-number for a not-a-number.
#[test]
fn test_fold_whole() {
    // Bits from one linear congruence: subnormals, zeros of both signs,
    // infinities and not-a-numbers among the full range.
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut bits = |count: usize| -> Vec<u64> {
        (0..count)
            .map(|_| {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                seed
            })
            .collect()
    };
    for edge in [1_usize, 2, 3, 7, 11] {
        for bounded in [false, true] {
            let words = bits(edge.pow(4));
            let doubles: Vec<u64> = words
                .iter()
                .map(|&word| match bounded {
                    true => {
                        (word & 1 << 63)
                            | ((word & !(1 << 63)) % 0x4330_0000_0000_0000)
                    }
                    false => word,
                })
                .collect();
            let singles: Vec<u32> = words
                .iter()
                .map(|&word| {
                    let raw = u32::try_from(word >> 32).unwrap_or(0);
                    match bounded {
                        true => {
                            (raw & 1 << 31) | ((raw & !(1 << 31)) % 0x4b00_0000)
                        }
                        false => raw,
                    }
                })
                .collect();
            for encoding in [Code::F32, Code::I32] {
                let [whole, _] =
                    wholes::<{ Width::Single }, u32>(&singles, encoding, edge);
                // SAFETY: the words are the bits of as many binary32 values,
                // read in place so the sum sees the bounds the fold sees.
                let floats: &[f32] = unsafe {
                    ::core::slice::from_raw_parts(
                        singles.as_ptr().cast(),
                        singles.len(),
                    )
                };
                let element = match encoding {
                    Code::F32 => {
                        <f32 as Sum<{ Tolerance::Exact }>>::sum(floats)
                            .to_bits()
                    }
                    // The sum written into a word as the encoding writes
                    // it: rounded to the nearest whole, ties to even,
                    // wrapped to the width.
                    _ => f64::from(chunked(&singles, |bits| {
                        bits.cast_signed() as f32
                    }))
                    .round_ties_even() as i64 as u32,
                };
                let missing = matches!(encoding, Code::F32)
                    && f32::from_bits(whole).is_nan()
                    && f32::from_bits(element).is_nan();
                assert!(
                    missing || whole == element,
                    "{edge} {bounded} {encoding:?} {whole:x} {element:x}"
                );
            }
            for encoding in [Code::F64, Code::I64] {
                let [whole, _] =
                    wholes::<{ Width::Double }, u64>(&doubles, encoding, edge);
                // SAFETY: the words are the bits of as many binary64 values,
                // read in place so the sum sees the bounds the fold sees.
                let floats: &[f64] = unsafe {
                    ::core::slice::from_raw_parts(
                        doubles.as_ptr().cast(),
                        doubles.len(),
                    )
                };
                let element = match encoding {
                    Code::F64 => {
                        <f64 as Sum<{ Tolerance::Exact }>>::sum(floats)
                            .to_bits()
                    }
                    // The sum written into a word as the encoding writes it.
                    _ => chunked(&doubles, |bits| bits.cast_signed() as f64)
                        .round_ties_even() as i64
                        as u64,
                };
                let missing = matches!(encoding, Code::F64)
                    && f64::from_bits(whole).is_nan()
                    && f64::from_bits(element).is_nan();
                assert!(
                    missing || whole == element,
                    "{edge} {bounded} {encoding:?} {whole:x} {element:x}"
                );
            }
        }
    }
}

/// The unary functions of the decoder layers (the activation, the
/// normalization and the rotary embedding) over BF16 and binary32 rows on
/// the row road (rows of `y` one after the other) and on the element road
/// (a column stride of two), into BF16: both answer the same bits.
#[test]
fn test_map() {
    let (rows, width) = (3_usize, 37_usize);
    let values = |at: usize| f32::from(u8::try_from(at % 23).unwrap_or(0));
    let a: Vec<u16> = (0..rows * width)
        .map(|at| brain(values(at) * 0.37 - 3.0))
        .collect();
    let f: Vec<f32> = (0..rows * width)
        .map(|at| values(at) * 0.21 + 0.05)
        .collect();
    let inputs = [
        (Code::Bf16, a.as_ptr().expose_provenance()),
        (Code::F32, f.as_ptr().expose_provenance()),
    ];
    let maps: [fn(Operand, Operand) -> Status; 9] = [
        |y, x| Maps::<{ Unary::Silu }, { Width::Single }>::map(y, x, 0.0, 0.0),
        |y, x| Maps::<{ Unary::Rsqrt }, { Width::Single }>::map(y, x, 0.0, 0.0),
        |y, x| {
            Maps::<{ Unary::PowScalar }, { Width::Single }>::map(y, x, 2.0, 0.0)
        },
        |y, x| {
            Maps::<{ Unary::PowScalar }, { Width::Single }>::map(y, x, 1.7, 0.0)
        },
        |y, x| Maps::<{ Unary::Sin }, { Width::Single }>::map(y, x, 0.0, 0.0),
        |y, x| Maps::<{ Unary::Cos }, { Width::Single }>::map(y, x, 0.0, 0.0),
        |y, x| Maps::<{ Unary::Neg }, { Width::Single }>::map(y, x, 0.0, 0.0),
        |y, x| Maps::<{ Unary::Exp }, { Width::Single }>::map(y, x, 0.0, 0.0),
        |y, x| Maps::<{ Unary::Log }, { Width::Single }>::map(y, x, 0.0, 0.0),
    ];
    for (encoding, at) in inputs {
        for mapped in maps {
            let mut ys =
                [vec![0_u16; rows * width], vec![0_u16; 2 * rows * width]];
            for (y, stride) in ys.iter_mut().zip([1_isize, 2]) {
                let out = y.as_mut_ptr().expose_provenance();
                let to = operand(
                    out,
                    Code::Bf16,
                    &[rows, width],
                    &[stride * 37, stride],
                );
                let x = operand(at, encoding, &[rows, width], &[37, 1]);
                assert_eq!(mapped(to, x), Status::Done);
            }
            let spread: Vec<u16> = ys[1].iter().step_by(2).copied().collect();
            assert_eq!(ys[0], spread);
            assert!(ys[0].iter().any(|&bits| bits != 0));
        }
    }
}

/// The dot road over BF16 rows on four-byte bounds against the panel road
/// over the same values in binary32, into binary32 cells with `alpha` two
/// and into BF16 cells with `alpha` one: five rows by ten columns over a
/// depth of 40 (a whole block of 32 depths and a part of one) on the tiles,
/// nine rows by 140 columns over a depth of 288 (a step past the first, a
/// block of columns past the first) on the band road, there also with the
/// weight held along its columns, and that weight over one row and over a
/// depth of 40 on the strip road; every sum exact, so both answer the same
/// cells.
#[test]
fn test_gemm_dot() {
    let shapes = [
        (5_usize, 10_usize, 40_usize, false),
        (9, 140, 288, false),
        (9, 1100, 1088, false),
        (130, 140, 1088, false),
        (520, 40, 1088, false),
    ];
    let lined = [(9, 140, 288, true), (1, 70, 40, true), (9, 6, 40, true)];
    for (m, n, k, lined) in shapes.into_iter().chain(lined) {
        for (cells, alpha) in [(Code::F32, 2.0), (Code::Bf16, 1.0)] {
            let [dot, panel] = gemm_pair([m, n, k], lined, cells, alpha);
            assert_eq!(dot, panel);
            assert!(panel.iter().any(|&cell| cell != 0));
        }
    }
}

/// The paired product of the linear layer `x · weightᵀ + bias` (the weight
/// stored `[out, in]`) against the product of [`Products`] on the same
/// operands, into binary32 cells with `alpha` two and into BF16 cells with
/// `alpha` one: every sum exact, so both answer the same cells over the tiles
/// of four rows, the rows and columns past them, two spans of columns and a
/// part of a block of depths; binary32 operands take the product of
/// [`Products`] itself. Then inexact sums over six rows, seventy columns and
/// a depth of 200: each cell the bits of its sixteen chains of the pair dot
/// of the vector set summed in the tree of eight, four, two and one lanes.
#[test]
fn test_gemm_paired() {
    let shapes = [(5_usize, 10_usize, 40_usize), (1, 70, 40), (13, 131, 96)];
    for [m, n, k] in shapes.map(|(m, n, k)| [m, n, k]) {
        for (cells, alpha) in [(Code::F32, 2.0), (Code::Bf16, 1.0)] {
            let [paired, product] = paired_pair([m, n, k], cells, alpha);
            assert_eq!(paired, product);
            assert!(product.iter().any(|&cell| cell != 0));
        }
    }
    let [m, n, k] = [6_usize, 70_usize, 200_usize];
    let value = |at: usize| {
        let ratio = f32::from(u8::try_from(at * 37 % 251).unwrap_or_default());
        brain(ratio / 64.0 - 1.9)
    };
    let x: Vec<u16> = (0..m * k).map(value).collect();
    let w: Vec<u16> = (0..n * k).map(|at| value(at * 3 + 1)).collect();
    let mut y = vec![0.0_f32; m * n];
    let [across, down] = [n, k].map(|extent| isize::try_from(extent).unwrap());
    let at = y.as_mut_ptr().expose_provenance();
    let out = operand(at, Code::F32, &[m, n], &[across, 1]);
    let a = operand(
        x.as_ptr().expose_provenance(),
        Code::Bf16,
        &[m, k],
        &[down, 1],
    );
    let b = operand(
        w.as_ptr().expose_provenance(),
        Code::Bf16,
        &[k, n],
        &[1, down],
    );
    assert_eq!(
        Products::<{ Summation::Paired }>::gemm(out, a, b, None, 1.0),
        Status::Done
    );
    for r in 0..m {
        for c in 0..n {
            let mut chains: F32x16 = [-0.0; 16];
            let row = x[r * k..][..k].chunks(32);
            for (xs, ws) in row.zip(w[c * k..][..k].chunks(32)) {
                let [mut left, mut right] = [[0_u16; 32]; 2];
                left[..xs.len()].copy_from_slice(xs);
                right[..ws.len()].copy_from_slice(ws);
                chains = Fused::<{ VectorName::F32x16DotBf16x32Add }>::fused(
                    chains, left, right,
                );
            }
            let eights: [f32; 8] = from_fn(|l| chains[l] + chains[l + 8]);
            let fours: [f32; 4] = from_fn(|l| eights[l] + eights[l + 4]);
            let twos: [f32; 2] = from_fn(|l| fours[l] + fours[l + 2]);
            let cell = twos[0] + twos[1];
            assert_eq!(y[r * n + c].to_bits(), cell.to_bits(), "{r} {c}");
        }
    }
}

/// The cells of the linear layer over the extents `[m, n, k]` from the
/// paired product and from the product of [`Products`], the weight stored
/// `[out, in]`, each with a binary32 bias.
fn paired_pair([m, n, k]: [usize; 3], cells: Code, alpha: f64) -> [Vec<u8>; 2] {
    let value = |i: usize, j: usize, p: usize| {
        f32::from(u8::try_from((i * 7 + j * 3) % p).unwrap_or_default()) - 2.0
    };
    let x: Vec<f32> = (0..m * k).map(|at| value(at / k, at % k, 5)).collect();
    let w: Vec<f32> = (0..n * k).map(|at| value(at / k, at % k, 11)).collect();
    let words = |values: &[f32]| -> Vec<u32> {
        let pair = |&[low, high]: &[f32; 2]| {
            u32::from(brain(low)) | u32::from(brain(high)) << 16
        };
        values.as_chunks::<2>().0.iter().map(pair).collect()
    };
    let (xw, ww) = (words(&x), words(&w));
    let bias: Vec<f32> = (0..n).map(|c| value(c, 1, 3)).collect();
    let bias =
        operand(bias.as_ptr().expose_provenance(), Code::F32, &[n], &[1]);
    let [across, down] = [n, k].map(|extent| isize::try_from(extent).unwrap());
    let mut ys = [vec![0_u8; m * n * 4], vec![0_u8; m * n * 4]];
    for encoding in [Code::Bf16, Code::F32] {
        let [x, w] = match encoding {
            Code::Bf16 => [xw.as_ptr(), ww.as_ptr()].map(<*const u32>::cast),
            _ => [x.as_ptr(), w.as_ptr()].map(<*const f32>::cast::<u8>),
        }
        .map(<*const u8>::expose_provenance);
        let a = operand(x, encoding, &[m, k], &[down, 1]);
        let b = operand(w, encoding, &[k, n], &[1, down]);
        let [paired, product] = &mut ys;
        let [first, second] = [paired, product].map(|y| {
            operand(
                y.as_mut_ptr().expose_provenance(),
                cells,
                &[m, n],
                &[across, 1],
            )
        });
        assert_eq!(
            Products::<{ Summation::Paired }>::gemm(
                first,
                a,
                b,
                Some(bias),
                alpha
            ),
            Status::Done
        );
        assert_eq!(
            Products::<{ Summation::Single }>::gemm(
                second,
                a,
                b,
                Some(bias),
                alpha
            ),
            Status::Done
        );
        assert_eq!(ys[0], ys[1]);
    }
    ys
}

/// One query row of each of seven heads against the keys and against the
/// values of the key head the seven share (a grouped attention of one
/// position): the bits of the same products with that axis expanded, where
/// each head takes its own matrix.
#[test]
fn test_gemm_shared() {
    let (heads, groups, k, n) = (2_usize, 7_usize, 64_usize, 37_usize);
    let value = |at: usize, p: usize| {
        f32::from(u8::try_from(at * 7 % p).unwrap_or_default()) - 3.0
    };
    let bits = |count: usize, p: usize| -> Vec<u16> {
        (0..count).map(|at| brain(value(at, p))).collect()
    };
    let (q, keys) = (bits(heads * groups * k, 5), bits(heads * n * k, 11));
    let address = |bits: &[u16]| bits.as_ptr().expose_provenance();
    let stride = |count: usize| isize::try_from(count).unwrap_or_default();
    for (lined, shape) in [(false, [k, n]), (true, [n, k])] {
        let strides = match lined {
            false => [1, stride(k)],
            true => [stride(k), 1],
        };
        let (depth, inner) = (shape[0], shape[1]);
        let mut ys = [0, 1].map(|_| vec![0_u8; heads * groups * inner * 4]);
        for (y, axis) in ys.iter_mut().zip([0, 1]) {
            let out = operand(
                y.as_mut_ptr().expose_provenance(),
                Code::F32,
                &[heads, groups, 1, inner],
                &[stride(groups * inner), stride(inner), stride(inner), 1],
            );
            let a = operand(
                address(&q[..heads * groups * depth]),
                Code::Bf16,
                &[heads, groups, 1, depth],
                &[stride(groups * depth), stride(depth), stride(depth), 1],
            );
            let b = operand(
                address(&keys),
                Code::Bf16,
                &[heads, [1, groups][axis], depth, inner],
                &[stride(n * k), 0, strides[0], strides[1]],
            );
            assert_eq!(
                Products::<{ Summation::Single }>::gemm(out, a, b, None, 1.0),
                Status::Done
            );
        }
        assert_eq!(ys[0], ys[1]);
        assert!(ys[0].iter().any(|&byte| byte != 0));
    }
}

/// The cells of one product over BF16 words and over binary32 values of
/// [`test_gemm_dot`], the weight held along its columns where `lined` holds,
/// into `cells` with `alpha`, as their bytes.
fn gemm_pair(
    [m, n, k]: [usize; 3],
    lined: bool,
    cells: Code,
    alpha: f64,
) -> [Vec<u8>; 2] {
    let value = |i: usize, j: usize, p: usize| {
        f32::from(u8::try_from((i * 7 + j * 3) % p).unwrap_or_default()) - 2.0
    };
    let x: Vec<f32> = (0..m * k).map(|at| value(at / k, at % k, 5)).collect();
    let weight = |at: usize| match lined {
        true => value(at % n, at / n, 11),
        false => value(at / k, at % k, 11),
    };
    let w: Vec<f32> = (0..n * k).map(weight).collect();
    let words = |values: &[f32]| -> Vec<u32> {
        let pair = |&[low, high]: &[f32; 2]| {
            u32::from(brain(low)) | u32::from(brain(high)) << 16
        };
        values.as_chunks::<2>().0.iter().map(pair).collect()
    };
    let (xw, ww) = (words(&x), words(&w));
    let mut ys = [vec![0_u8; m * n * 4], vec![0_u8; m * n * 4]];
    let inputs = [
        (
            Code::Bf16,
            xw.as_ptr().expose_provenance(),
            ww.as_ptr().expose_provenance(),
        ),
        (
            Code::F32,
            x.as_ptr().expose_provenance(),
            w.as_ptr().expose_provenance(),
        ),
    ];
    let bias: Vec<f32> = (0..n).map(|c| value(c, 1, 3)).collect();
    let bias =
        operand(bias.as_ptr().expose_provenance(), Code::F32, &[n], &[1]);
    let [across, down] = [n, k].map(|extent| isize::try_from(extent).unwrap());
    for (y, (encoding, x, w)) in ys.iter_mut().zip(inputs) {
        let at = y.as_mut_ptr().expose_provenance();
        let out = operand(at, cells, &[m, n], &[across, 1]);
        let a = operand(x, encoding, &[m, k], &[down, 1]);
        let strides = [[1, down], [across, 1]][usize::from(lined)];
        let b = operand(w, encoding, &[k, n], &strides);
        assert_eq!(
            Products::<{ Summation::Single }>::gemm(
                out,
                a,
                b,
                Some(bias),
                alpha
            ),
            Status::Done
        );
    }
    ys
}

/// The ramp of a fill into binary32 and into 64-bit integers.
#[test]
fn test_fill() {
    let mut y = [0.0_f32; 4];
    let out =
        operand(y.as_mut_ptr().expose_provenance(), Code::F32, &[4], &[1]);
    assert_eq!(Fills::fill(out, 1.5, 2.0), Status::Done);
    assert_eq!(y, [1.5, 3.5, 5.5, 7.5]);
    let mut positions = [0_i64; 3];
    let at = positions.as_mut_ptr().expose_provenance();
    let out = operand(at, Code::I64, &[3], &[1]);
    assert_eq!(Fills::fill(out, 7.0, 1.0), Status::Done);
    assert_eq!(positions, [7, 8, 9]);
}

/// The broadcast of an operand onto another: equal extents and extents of
/// one fit from the innermost axis on, a longer rank and another extent do
/// not.
#[test]
fn test_fits() {
    let y = operand(0, Code::F32, &[2, 3], &[3, 1]);
    let row = operand(0, Code::F32, &[3], &[1]);
    let column = operand(0, Code::F32, &[2, 1], &[1, 0]);
    let other = operand(0, Code::F32, &[2], &[1]);
    let longer = operand(0, Code::F32, &[1, 2, 3], &[0, 3, 1]);
    assert!(Broadcasts::fits(y, y));
    assert!(Broadcasts::fits(row, y));
    assert!(Broadcasts::fits(column, y));
    assert!(!Broadcasts::fits(other, y));
    assert!(!Broadcasts::fits(longer, y));
    assert_eq!(Name::from_str("fits"), Ok(Name::Fits));
}

/// The encodings of integers and truth values against those of floats.
#[test]
fn test_integral() {
    for code in [Code::I8, Code::U8, Code::I16, Code::I32, Code::I64] {
        assert!(Integral::integral(code));
    }
    for code in [Code::Bool8, Code::I4, Code::U4] {
        assert!(Integral::integral(code));
    }
    for code in [Code::F32, Code::F64, Code::Bf16, Code::F16, Code::E2m1] {
        assert!(!Integral::integral(code));
    }
    assert!(!Integral::integral(Code::Q4_0));
    assert_eq!(Name::from_str("integral"), Ok(Name::Integral));
}

/// The choice of each element by a Bool8 condition, one side broadcast.
#[test]
fn test_select() {
    let condition = [1_u8, 0, 0, 1];
    let a = [1.0_f32, 2.0, 3.0, 4.0];
    let b = [-1.0_f32];
    let mut y = [0.0_f32; 4];
    let c = condition.as_ptr().expose_provenance();
    let out = y.as_mut_ptr().expose_provenance();
    let status = Selects::select(
        operand(out, Code::F32, &[4], &[1]),
        operand(c, Code::Bool8, &[4], &[1]),
        operand(a.as_ptr().expose_provenance(), Code::F32, &[4], &[1]),
        operand(b.as_ptr().expose_provenance(), Code::F32, &[1], &[0]),
    );
    assert_eq!(status, Status::Done);
    assert_eq!(y, [1.0, -1.0, -1.0, 4.0]);
}

/// The rows of a BF16 table each index names, a negative index from the
/// end, and an index past the table.
#[test]
fn test_take() {
    let table: Vec<u16> = (1..=6_u8).map(|at| brain(f32::from(at))).collect();
    let index = [2_i64, -3];
    let mut y = [0_u16; 4];
    let at = table.as_ptr().expose_provenance();
    let rows = operand(at, Code::Bf16, &[3, 2], &[2, 1]);
    let ids =
        operand(index.as_ptr().expose_provenance(), Code::I64, &[2], &[1]);
    let out = operand(
        y.as_mut_ptr().expose_provenance(),
        Code::Bf16,
        &[2, 2],
        &[2, 1],
    );
    assert_eq!(Takes::take(out, rows, 0, ids), Status::Done);
    assert_eq!(y, [5.0_f32, 6.0, 1.0, 2.0].map(brain));
    let past = [3_i64];
    let ids = operand(past.as_ptr().expose_provenance(), Code::I64, &[1], &[1]);
    let out = operand(
        y.as_mut_ptr().expose_provenance(),
        Code::Bf16,
        &[1, 2],
        &[2, 1],
    );
    assert_eq!(Takes::take(out, rows, 0, ids), Status::Index);
}

/// The rows of a binary32 source written into a BF16 table along its
/// middle axis at the places an index names.
#[test]
fn test_put() {
    let mut table = [0_u16; 8];
    let source = [1.0_f32, 2.0, 3.0, 4.0];
    let index = [3_i64, 1];
    let at = table.as_mut_ptr().expose_provenance();
    let rows = operand(at, Code::Bf16, &[1, 4, 2], &[8, 2, 1]);
    let ids =
        operand(index.as_ptr().expose_provenance(), Code::I64, &[2], &[1]);
    let from = operand(
        source.as_ptr().expose_provenance(),
        Code::F32,
        &[1, 2, 2],
        &[4, 2, 1],
    );
    assert_eq!(Puts::put(rows, 1, ids, from), Status::Done);
    let zero = brain(0.0);
    let expected = [
        zero,
        zero,
        brain(3.0),
        brain(4.0),
        zero,
        zero,
        brain(1.0),
        brain(2.0),
    ];
    assert_eq!(table, expected);
}

/// The copy of rows along their elements as runs of bytes, with an expanded
/// axis between them (the key and value heads of a grouped attention), over
/// one row and over two axes held one after the other in one run, and of a
/// transposed view through each element into another encoding.
#[test]
fn test_copy() {
    let held: Vec<u16> = (1..=12_u8).map(|at| brain(f32::from(at))).collect();
    let mut joined = [0_u16; 24];
    let at = held.as_ptr().expose_provenance();
    let from = operand(at, Code::Bf16, &[2, 1, 2, 3], &[6, 0, 3, 1]);
    let out = joined.as_mut_ptr().expose_provenance();
    let to = operand(out, Code::Bf16, &[2, 2, 2, 3], &[12, 6, 3, 1]);
    assert_eq!(Copies::<{ Rounding::Kept }>::copy(to, from), Status::Done);
    let groups = [&held[..6], &held[..6], &held[6..], &held[6..]];
    assert_eq!(joined.as_slice(), groups.concat());
    let x = [1.0_f32, 2.0, 3.0, 4.0, 5.0, 6.0].map(brain);
    let at = x.as_ptr().expose_provenance();
    let mut y = [0_u16; 12];
    let from = operand(at, Code::Bf16, &[2, 1, 3], &[3, 0, 1]);
    let out = y.as_mut_ptr().expose_provenance();
    let to = operand(out, Code::Bf16, &[2, 2, 3], &[6, 3, 1]);
    assert_eq!(Copies::<{ Rounding::Kept }>::copy(to, from), Status::Done);
    let expected = [
        1.0_f32, 2.0, 3.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 4.0, 5.0, 6.0,
    ];
    assert_eq!(y, expected.map(brain));
    let mut z = [0.0_f32; 6];
    let from = operand(at, Code::Bf16, &[3, 2], &[1, 3]);
    let out = z.as_mut_ptr().expose_provenance();
    let to = operand(out, Code::F32, &[3, 2], &[2, 1]);
    assert_eq!(Copies::<{ Rounding::Kept }>::copy(to, from), Status::Done);
    assert_eq!(z, [1.0, 4.0, 2.0, 5.0, 3.0, 6.0]);
    let mut turned = [0_u16; 6];
    let from = operand(at, Code::Bf16, &[3, 2], &[1, 3]);
    let out = turned.as_mut_ptr().expose_provenance();
    let to = operand(out, Code::Bf16, &[3, 2], &[2, 1]);
    assert_eq!(Copies::<{ Rounding::Kept }>::copy(to, from), Status::Done);
    assert_eq!(turned, [1.0_f32, 4.0, 2.0, 5.0, 3.0, 6.0].map(brain));
    let mut narrowed = [0_u16; 6];
    let at = z.as_ptr().expose_provenance();
    let from = operand(at, Code::F32, &[3, 2], &[2, 1]);
    let out = narrowed.as_mut_ptr().expose_provenance();
    let to = operand(out, Code::Bf16, &[3, 2], &[2, 1]);
    assert_eq!(Copies::<{ Rounding::Kept }>::copy(to, from), Status::Done);
    assert_eq!(narrowed, turned);
}

/// The sum, the difference, the product and the quotient of BF16 rows with
/// a binary32 row broadcast over them and with a constant, on the row road
/// (rows of `y` one after the other) and on the element road (a column
/// stride of two), into BF16: both answer the same bits.
#[test]
fn test_zip() {
    zip_roads::<{ Binary::Add }>();
    zip_roads::<{ Binary::Sub }>();
    zip_roads::<{ Binary::Mul }>();
    zip_roads::<{ Binary::Div }>();
}

/// The zip `OP` of BF16 rows with a binary32 row broadcast over them and
/// with a constant alone, on the row road and on the element road, into
/// BF16: both answer the same bits.
fn zip_roads<const OP: Binary>() {
    let [rows, width] = [3_usize, 37];
    let a: Vec<u16> = (0..rows * width)
        .map(|at| {
            brain(f32::from(u8::try_from(at % 23).unwrap_or(0)) * 0.37 - 3.0)
        })
        .collect();
    let b: Vec<f32> = (0..width)
        .map(|at| f32::from(u8::try_from(at % 11).unwrap_or(0)) * 1.3 + 0.1)
        .collect();
    let [a_at, b_at] = [
        a.as_ptr().expose_provenance(),
        b.as_ptr().expose_provenance(),
    ];
    let row = operand(b_at, Code::F32, &[width], &[1]);
    for w in [Some(row), None] {
        let mut ys = [vec![0_u16; rows * width], vec![0_u16; 2 * rows * width]];
        for (y, stride) in ys.iter_mut().zip([1_isize, 2]) {
            let out = y.as_mut_ptr().expose_provenance();
            let to = operand(
                out,
                Code::Bf16,
                &[rows, width],
                &[stride * 37, stride],
            );
            let x = operand(a_at, Code::Bf16, &[rows, width], &[37, 1]);
            let status =
                Zips::<OP, { Width::Single }>::zip(to, x, w, 0.75, 1.5);
            assert_eq!(status, Status::Done);
        }
        let spread: Vec<u16> = ys[1].iter().step_by(2).copied().collect();
        assert_eq!(ys[0], spread);
    }
}

/// The softmax of BF16 rows over their last axis on the row road and over
/// the same rows held as columns (axis zero of the transposed view) on the
/// element road: both answer the same bits, and each row sums to one.
#[test]
fn test_softmax() {
    let (rows, width) = (3_usize, 29_usize);
    let x: Vec<u16> = (0..rows * width)
        .map(|at| {
            brain(f32::from(u8::try_from(at % 13).unwrap_or(0)) * 0.5 - 2.0)
        })
        .collect();
    let at = x.as_ptr().expose_provenance();
    let mut lined = vec![0.0_f32; rows * width];
    let mut walked = vec![0.0_f32; rows * width];
    let out = lined.as_mut_ptr().expose_provenance();
    let to = operand(out, Code::F32, &[rows, width], &[29, 1]);
    let from = operand(at, Code::Bf16, &[rows, width], &[29, 1]);
    assert_eq!(
        Normalizes::<{ Softmax::Plain }, { Width::Single }>::softmax(
            to, from, 1
        ),
        Status::Done
    );
    let out = walked.as_mut_ptr().expose_provenance();
    let to = operand(out, Code::F32, &[width, rows], &[3, 1]);
    let from = operand(at, Code::Bf16, &[width, rows], &[1, 29]);
    assert_eq!(
        Normalizes::<{ Softmax::Plain }, { Width::Single }>::softmax(
            to, from, 0
        ),
        Status::Done
    );
    let turned: Vec<f32> = (0..rows * width)
        .map(|at| walked[(at % width) * rows + at / width])
        .collect();
    assert_eq!(lined, turned);
    let sum: f32 = lined[..width].iter().sum();
    assert!((sum - 1.0).abs() < 1.0e-5);
}

/// Three rotation matrices of two by two over pairs of fourteen heads (the
/// rotary rows of a decoder) on the tiny road, and the same batch with a
/// bias of zeros on the strip road, into BF16: both answer the same bits.
#[test]
fn test_gemm_tiny() {
    let values = |at: usize| f32::from(u8::try_from(at % 19).unwrap_or(0));
    let a: Vec<u16> =
        (0..12).map(|at| brain(values(at) * 0.25 - 1.5)).collect();
    let b: Vec<u16> =
        (0..84).map(|at| brain(values(at) * 0.5 + 0.75)).collect();
    let zeros = [0_u16; 14];
    let mut ys = [[0_u16; 84]; 2];
    for (y, bias) in ys.iter_mut().zip([false, true]) {
        let at = a.as_ptr().expose_provenance();
        let x = operand(at, Code::Bf16, &[3, 2, 2], &[4, 2, 1]);
        let at = b.as_ptr().expose_provenance();
        let w = operand(at, Code::Bf16, &[3, 2, 14], &[28, 14, 1]);
        let out = y.as_mut_ptr().expose_provenance();
        let to = operand(out, Code::Bf16, &[3, 2, 14], &[28, 14, 1]);
        let at = zeros.as_ptr().expose_provenance();
        let added =
            bias.then(|| operand(at, Code::Bf16, &[1, 1, 14], &[0, 0, 1]));
        assert_eq!(
            Products::<{ Summation::Single }>::gemm(to, x, w, added, 1.0),
            Status::Done
        );
    }
    assert_eq!(ys[0], ys[1]);
    assert!(ys[0].iter().any(|&cell| cell != 0));
}

/// The exponential of sixteen lanes over the whole range of its argument
/// (past both bounds, the subnormal answers, the largest finite ones, the
/// infinities and NaN): the bits of the exponential of the math set at each
/// lane.
#[test]
fn test_exp() {
    let ends = [
        f32::NEG_INFINITY,
        -110.0,
        -104.0,
        -103.97,
        -100.5,
        -87.34,
        -0.0,
        0.0,
        88.72,
        88.73,
        104.0,
        f32::INFINITY,
        f32::NAN,
        1.0e-8,
        -1.0e-8,
        0.5,
    ];
    let steps = (0..4096).map(|at| f32::from(u16::try_from(at).unwrap_or(0)));
    let sweep: Vec<f32> = steps.map(|at| at * 0.0517 - 106.0).collect();
    for &lanes in sweep.as_chunks::<16>().0.iter().chain([&ends]) {
        let answers = <F32x16 as Map<{ VectorName::F32x16Exp }>>::map(lanes);
        let expected = lanes.map(
            <f32 as ::polyasm_plugin_math::Elementary<
                { ::polyasm_plugin_math::Tolerance::Exact },
            >>::exp,
        );
        assert_eq!(answers.map(f32::to_bits), expected.map(f32::to_bits));
    }
}

/// The bfloat16 narrowing of sixteen lanes over every bfloat16 pattern with
/// the low halves below, at and past both ties, and the infinities and NaN
/// of both signs: the bits the element road of the copy writes at each lane.
#[test]
fn test_narrow() {
    let lows = [0_u32, 0x7fff, 0x8000, 0x8001, 0xffff];
    let sweep: Vec<f32> = (0..1_u32 << 16)
        .flat_map(|high| lows.map(|low| f32::from_bits(high << 16 | low)))
        .collect();
    let ends = [
        f32::NEG_INFINITY,
        f32::INFINITY,
        f32::NAN,
        -f32::NAN,
        f32::from_bits(0x7f80_0001),
        f32::from_bits(0xff80_0001),
        f32::MAX,
        f32::MIN,
        f32::from_bits(0x7f7f_8000),
        f32::from_bits(0x0000_8000),
        f32::from_bits(0x0001_8000),
        f32::from_bits(0x8000_7fff),
        0.0,
        -0.0,
        1.0,
        -1.0,
    ];
    for lanes in sweep.as_chunks::<16>().0.iter().chain([&ends]) {
        let mut copied = [0_u16; 32];
        let at = lanes.as_ptr().expose_provenance();
        let from = operand(at, Code::F32, &[16], &[1]);
        let out = copied.as_mut_ptr().expose_provenance();
        let to = operand(out, Code::Bf16, &[16], &[2]);
        assert_eq!(Copies::<{ Rounding::Kept }>::copy(to, from), Status::Done);
        let expected: [u16; 16] = ::core::array::from_fn(|j| copied[2 * j]);
        assert_eq!(
            <F32x16 as Map<{ VectorName::F32x16NarrowBf16 }>>::map(*lanes),
            expected
        );
    }
}

/// The row-major binary32 operand at `address` over `extents`.
#[cfg(feature = "alloc")]
fn rows_at(address: usize, extents: &[usize]) -> Operand {
    let mut strides = [0_isize; RANK];
    let mut stride = 1_isize;
    for axis in (0..extents.len()).rev() {
        strides[axis] = stride;
        stride *= isize::try_from(extents[axis]).unwrap_or_default();
    }
    operand(address, Code::F32, extents, &strides[..extents.len()])
}

/// The row-major binary32 operand of `values` over `extents`.
#[cfg(feature = "alloc")]
fn rows(values: &[f32], extents: &[usize]) -> Operand {
    rows_at(values.as_ptr().expose_provenance(), extents)
}

/// The row-major binary32 operand of `values` over `extents` for writing.
#[cfg(feature = "alloc")]
fn rows_mut(values: &mut [f32], extents: &[usize]) -> Operand {
    rows_at(values.as_mut_ptr().expose_provenance(), extents)
}

/// The layers of `torch.nn` over binary32 rows: a grouped, strided, padded
/// and dilated convolution and both poolings against their direct loops,
/// and the layer, group and batch normalizations against their formulas.
#[cfg(feature = "alloc")]
#[test]
fn test_layers_nn() {
    let [batch, channels, height, width] = [2_usize, 4, 5, 6];
    let [outs, groups, kh, kw] = [6_usize, 2, 3, 2];
    let [sh, sw, ph, pw, dh, dw] = [2_usize, 1, 1, 1, 1, 2];
    let oh = (height + 2 * ph - dh * (kh - 1) - 1) / sh + 1;
    let ow = (width + 2 * pw - dw * (kw - 1) - 1) / sw + 1;
    let small = |at: usize, by: usize| {
        f32::from(u8::try_from(at % by).unwrap_or(0)) - 3.0
    };
    let planes = [batch, channels, height, width];
    let x: Vec<f32> = (0..planes.iter().product())
        .map(|at| small(at, 7))
        .collect();
    let (part, share) = (channels / groups, outs / groups);
    let weight: Vec<f32> =
        (0..outs * part * kh * kw).map(|at| small(at, 5)).collect();
    let bias: Vec<f32> = (0..outs).map(|at| small(at, 4)).collect();
    let input = |n: usize, c: usize, r: usize, s: usize| {
        (r >= ph && s >= pw && r - ph < height && s - pw < width)
            .then(|| x[((n * channels + c) * height + r - ph) * width + s - pw])
    };
    let mut convolved = vec![0.0_f32; batch * outs * oh * ow];
    let mut expected = convolved.clone();
    for n in 0..batch {
        for o in 0..outs {
            for i in 0..oh {
                for j in 0..ow {
                    let mut sum = bias[o];
                    for c in 0..part {
                        for a in 0..kh {
                            for b in 0..kw {
                                let channel = o / share * part + c;
                                let at = (i * sh + a * dh, j * sw + b * dw);
                                if let Some(v) = input(n, channel, at.0, at.1) {
                                    sum += v * weight
                                        [((o * part + c) * kh + a) * kw + b];
                                }
                            }
                        }
                    }
                    expected[((n * outs + o) * oh + i) * ow + j] = sum;
                }
            }
        }
    }
    let y = rows_mut(&mut convolved, &[batch, outs, oh, ow]);
    let kernels = rows(&weight, &[outs, part, kh, kw]);
    let shifts = rows(&bias, &[outs]);
    assert_eq!(
        Layers::conv(
            y,
            rows(&x, &planes),
            kernels,
            Some(shifts),
            sh,
            sw,
            ph,
            pw,
            dh,
            dw,
            groups,
        ),
        Status::Done
    );
    assert_eq!(convolved, expected);
    // Windows of two by two two apart, the pooling of the networks: each
    // window in turn, its rows first, the bits of a sum in that order.
    let [qh, qw] = [height / 2, width / 2];
    let quads = [batch, channels, qh, qw];
    let mut answers = [0, 1].map(|_| vec![0.0_f32; batch * channels * qh * qw]);
    let [most, average] = &mut answers;
    assert_eq!(
        Layers::pool::<{ Pooling::Max }>(
            rows_mut(most, &quads),
            rows(&x, &planes),
            2,
            2,
            2,
            2,
            0,
            0,
            1,
            1,
        ),
        Status::Done
    );
    assert_eq!(
        Layers::pool::<{ Pooling::Average }>(
            rows_mut(average, &quads),
            rows(&x, &planes),
            2,
            2,
            2,
            2,
            0,
            0,
            1,
            1,
        ),
        Status::Done
    );
    for (at, (&most, &average)) in
        answers[0].iter().zip(&answers[1]).enumerate()
    {
        let (plane, i, j) = (at / (qh * qw), at / qw % qh, at % qw);
        let window = [(0, 0), (0, 1), (1, 0), (1, 1)]
            .map(|(a, b)| x[(plane * height + 2 * i + a) * width + 2 * j + b]);
        let top = window[1..]
            .iter()
            .fold(window[0], |held, &w| if held < w { w } else { held });
        let sum = window.iter().fold(0.0_f32, |sum, &w| sum + w);
        assert_eq!(most.to_bits(), top.to_bits(), "max {at}");
        assert_eq!(average.to_bits(), (sum / 4.0).to_bits(), "mean {at}");
    }
    let mut largest = vec![0.0_f32; batch * channels * oh * ow];
    let mut mean = largest.clone();
    let pooled = [batch, channels, oh, ow];
    assert_eq!(
        Layers::pool::<{ Pooling::Max }>(
            rows_mut(&mut largest, &pooled),
            rows(&x, &planes),
            kh,
            kw,
            sh,
            sw,
            ph,
            pw,
            dh,
            dw,
        ),
        Status::Done
    );
    assert_eq!(
        Layers::pool::<{ Pooling::Average }>(
            rows_mut(&mut mean, &pooled),
            rows(&x, &planes),
            kh,
            kw,
            sh,
            sw,
            ph,
            pw,
            dh,
            dw,
        ),
        Status::Done
    );
    for n in 0..batch {
        for c in 0..channels {
            for i in 0..oh {
                for j in 0..ow {
                    let window: Vec<f32> = (0..kh * kw)
                        .map(|k| (i * sh + k / kw * dh, j * sw + k % kw * dw))
                        .map(|at| {
                            input(n, c, at.0, at.1).unwrap_or(f32::NEG_INFINITY)
                        })
                        .collect();
                    let at = ((n * channels + c) * oh + i) * ow + j;
                    let top = window
                        .iter()
                        .copied()
                        .fold(f32::NEG_INFINITY, f32::max);
                    let sum: f32 =
                        window.iter().filter(|v| v.is_finite()).sum();
                    assert_eq!(largest[at], top);
                    assert!((mean[at] - sum / 6.0).abs() < 1.0e-6);
                }
            }
        }
    }
    let epsilon = 1.0e-5;
    let gain: Vec<f32> = (0..channels).map(|at| small(at, 3) + 4.0).collect();
    let moved: Vec<f32> = (0..channels).map(|at| small(at, 5)).collect();
    let spread: Vec<f32> = (0..channels).map(|at| small(at, 2) + 5.0).collect();
    let mut batched = vec![0.0_f32; x.len()];
    let mut grouped = batched.clone();
    assert_eq!(
        Layers::batch_norm(
            rows_mut(&mut batched, &planes),
            rows(&x, &planes),
            rows(&moved, &[channels]),
            rows(&spread, &[channels]),
            Some(rows(&gain, &[channels])),
            Some(rows(&bias[..channels], &[channels])),
            epsilon,
        ),
        Status::Done
    );
    assert_eq!(
        Layers::group_norm(
            rows_mut(&mut grouped, &planes),
            rows(&x, &planes),
            groups,
            Some(rows(&gain, &[channels])),
            Some(rows(&bias[..channels], &[channels])),
            epsilon,
        ),
        Status::Done
    );
    let place = height * width;
    for (at, &v) in x.iter().enumerate() {
        let c = at / place % channels;
        let alpha = 1.0 / (spread[c] + 1.0e-5_f32).sqrt() * gain[c];
        let beta = bias[c] - moved[c] * alpha;
        assert_eq!(batched[at], v * alpha + beta);
        let start = at / (part * place) * part * place;
        let group = &x[start..start + part * place];
        let average = group.iter().map(|&v| f64::from(v)).sum::<f64>() / 60.0;
        let variance = group
            .iter()
            .map(|&v| (f64::from(v) - average).powi(2))
            .sum::<f64>()
            / 60.0;
        let normal = (f64::from(v) - average) / (variance + 1.0e-5).sqrt()
            * f64::from(gain[c])
            + f64::from(bias[c]);
        assert!((f64::from(grouped[at]) - normal).abs() < 1.0e-4);
    }
    let lines = [batch * channels, place];
    let mut layered = vec![0.0_f32; x.len()];
    let gains: Vec<f32> = (0..place).map(|at| small(at, 3) + 4.0).collect();
    let shifts: Vec<f32> = (0..place).map(|at| small(at, 5)).collect();
    assert_eq!(
        Layers::layer_norm(
            rows_mut(&mut layered, &lines),
            rows(&x, &lines),
            Some(rows(&gains, &[place])),
            Some(rows(&shifts, &[place])),
            1,
            epsilon,
        ),
        Status::Done
    );
    for (at, &v) in x.iter().enumerate() {
        let line = &x[at / place * place..(at / place + 1) * place];
        let average = line.iter().map(|&v| f64::from(v)).sum::<f64>() / 30.0;
        let variance = line
            .iter()
            .map(|&v| (f64::from(v) - average).powi(2))
            .sum::<f64>()
            / 30.0;
        let normal = (f64::from(v) - average) / (variance + 1.0e-5).sqrt()
            * f64::from(gains[at % place])
            + f64::from(shifts[at % place]);
        assert!((f64::from(layered[at]) - normal).abs() < 1.0e-4);
    }
}

/// The affine row road of BF16 rows of bits across their whole range under a
/// BF16 gain and shift of one row, of rank one and of rank two, against its
/// composition over the same input read two elements apart: the same bits,
/// NaN for NaN.
#[cfg(feature = "alloc")]
#[test]
fn test_layer_affine_road() {
    let (rows, width) = (3_usize, 50_usize);
    let bits = |at: usize, by: u32| {
        let at = u32::try_from(at).unwrap_or(0).wrapping_mul(by) >> 16;
        u16::try_from(at).unwrap_or(0)
    };
    let x: Vec<u16> =
        (0..rows * width).map(|at| bits(at, 0x9e37_79b9)).collect();
    let gain: Vec<u16> = (0..width).map(|at| bits(at, 0x85eb_ca6b)).collect();
    let shift: Vec<u16> = (0..width).map(|at| bits(at, 0xc2b2_ae35)).collect();
    let spread: Vec<u16> = x.iter().flat_map(|&v| [v, 0]).collect();
    let at = |values: &[u16]| values.as_ptr().expose_provenance();
    let shape = [rows, width];
    let lined = operand(at(&x), Code::Bf16, &shape, &[50, 1]);
    let apart = operand(at(&spread), Code::Bf16, &shape, &[100, 2]);
    let out = |values: &mut [u16]| {
        let to = values.as_mut_ptr().expose_provenance();
        operand(to, Code::Bf16, &shape, &[50, 1])
    };
    let wide = |bits: u16| f32::from_bits(u32::from(bits) << 16);
    for (extents, strides) in
        [(&[width][..], &[1_isize][..]), (&[1, width], &[50, 1])]
    {
        let [g, s] = [&gain, &shift]
            .map(|values| operand(at(values), Code::Bf16, extents, strides));
        let mut road = vec![0_u16; rows * width];
        let mut body = vec![0_u16; rows * width];
        let affine = |y, x| Layers::elementwise_affine(y, x, Some(g), Some(s));
        assert_eq!(affine(out(&mut road), lined), Status::Done);
        assert_eq!(affine(out(&mut body), apart), Status::Done);
        for (at, (&a, &b)) in road.iter().zip(&body).enumerate() {
            let nan = wide(a).is_nan() && wide(b).is_nan();
            assert!(a == b || nan, "{at}: {a:#06x} {b:#06x}");
        }
    }
}

/// The gated activation of every BF16 gate value, times up projections of
/// bits across their whole range, on the row road answers the bits of its
/// composition over the same values read two elements apart, NaN for NaN.
#[cfg(feature = "alloc")]
#[test]
fn test_layer_gated_every_gate() {
    let (rows, width) = (1024_usize, 64_usize);
    let gate: Vec<u16> = (0..=u16::MAX).collect();
    let up: Vec<u16> = gate
        .iter()
        .map(|&bits| bits.wrapping_mul(0x9e37).rotate_left(5))
        .collect();
    let spread = |values: &[u16]| -> Vec<u16> {
        values.iter().flat_map(|&v| [v, 0]).collect()
    };
    let (gate_apart, up_apart) = (spread(&gate), spread(&up));
    let shape = [rows, width];
    let at = |values: &[u16]| values.as_ptr().expose_provenance();
    let lined =
        |values: &[u16]| operand(at(values), Code::Bf16, &shape, &[64, 1]);
    let apart =
        |values: &[u16]| operand(at(values), Code::Bf16, &shape, &[128, 2]);
    let mut road = vec![0_u16; rows * width];
    let mut body = vec![0_u16; rows * width];
    let out = |values: &mut [u16]| {
        let to = values.as_mut_ptr().expose_provenance();
        operand(to, Code::Bf16, &shape, &[64, 1])
    };
    assert_eq!(
        Layers::gated_silu(out(&mut road), lined(&gate), lined(&up)),
        Status::Done
    );
    assert_eq!(
        Layers::gated_silu(
            out(&mut body),
            apart(&gate_apart),
            apart(&up_apart)
        ),
        Status::Done
    );
    let wide = |bits: u16| f32::from_bits(u32::from(bits) << 16);
    for (at, (&a, &b)) in road.iter().zip(&body).enumerate() {
        let nan = wide(a).is_nan() && wide(b).is_nan();
        assert!(a == b || nan, "{at}: {a:#06x} {b:#06x}");
    }
}

/// The row roads of the gated activation and the root-mean-square norms
/// over BF16 rows of 50 elements (three runs of sixteen and a part run)
/// against their compositions over the same values read two elements
/// apart: the gated activation answers the same bits, the norms within one
/// BF16 rounding of the order of their sums.
#[cfg(feature = "alloc")]
#[test]
fn test_layer_roads() {
    let (rows, width) = (3_usize, 50_usize);
    let value = |at: usize, by: usize| {
        brain(f32::from(u8::try_from(at % by).unwrap_or(0)) * 0.25 - 2.0)
    };
    let gate: Vec<u16> = (0..rows * width).map(|at| value(at, 23)).collect();
    let up: Vec<u16> = (0..rows * width).map(|at| value(at, 17)).collect();
    let gain: Vec<u16> = (0..width).map(|at| value(at, 11)).collect();
    let spread = |values: &[u16]| -> Vec<u16> {
        values.iter().flat_map(|&v| [v, 0]).collect()
    };
    let (gate_apart, up_apart) = (spread(&gate), spread(&up));
    let shape = [rows, width];
    let at = |values: &[u16]| values.as_ptr().expose_provenance();
    let lined =
        |values: &[u16]| operand(at(values), Code::Bf16, &shape, &[50, 1]);
    let apart =
        |values: &[u16]| operand(at(values), Code::Bf16, &shape, &[100, 2]);
    let weight = operand(at(&gain), Code::Bf16, &[width], &[1]);
    let mut road = vec![0_u16; rows * width];
    let mut body = vec![0_u16; rows * width];
    let out = |values: &mut [u16]| {
        let to = values.as_mut_ptr().expose_provenance();
        operand(to, Code::Bf16, &shape, &[50, 1])
    };
    assert_eq!(
        Layers::gated_silu(out(&mut road), lined(&gate), lined(&up)),
        Status::Done
    );
    assert_eq!(
        Layers::gated_silu(
            out(&mut body),
            apart(&gate_apart),
            apart(&up_apart)
        ),
        Status::Done
    );
    assert_eq!(road, body);
    let wide = |bits: u16| f32::from_bits(u32::from(bits) << 16);
    let clamped = |y, gate, up| Layers::gated_clamped(y, gate, up, 1.702, 1.5);
    assert_eq!(
        clamped(out(&mut road), lined(&gate), lined(&up)),
        Status::Done
    );
    assert_eq!(
        clamped(out(&mut body), apart(&gate_apart), apart(&up_apart)),
        Status::Done
    );
    for (&a, &b) in road.iter().zip(&body) {
        let (a, b) = (wide(a), wide(b));
        assert!((a - b).abs() <= b.abs() / 64.0 + 1.0e-3, "{a} {b}");
    }
    // The gate and the up projection in turn along one row, as GPT-OSS
    // splits its gate_up projection, answer the bits of the lined rows.
    let both: Vec<u16> = gate
        .chunks(50)
        .zip(up.chunks(50))
        .flat_map(|(g, u)| g.iter().zip(u).flat_map(|(&g, &u)| [g, u]))
        .collect();
    let pairs = [0, 2]
        .map(|byte| operand(at(&both) + byte, Code::Bf16, &shape, &[100, 2]));
    let mut paired = vec![0_u16; rows * width];
    assert_eq!(clamped(out(&mut paired), pairs[0], pairs[1]), Status::Done);
    assert_eq!(paired, road);
    assert_eq!(
        Layers::gated_silu(out(&mut paired), pairs[0], pairs[1]),
        Status::Done
    );
    assert_eq!(
        Layers::gated_silu(out(&mut road), lined(&gate), lined(&up)),
        Status::Done
    );
    assert_eq!(paired, road);
    for wide_gain in [false, true] {
        let norm = |y, x| match wide_gain {
            true => Layers::rms_norm_wide(y, x, weight, 1.0e-6),
            false => Layers::rms_norm(y, x, weight, 1.0e-6),
        };
        assert_eq!(norm(out(&mut road), lined(&gate)), Status::Done);
        assert_eq!(norm(out(&mut body), apart(&gate_apart)), Status::Done);
        for (&a, &b) in road.iter().zip(&body) {
            let (a, b) = (wide(a), wide(b));
            assert!((a - b).abs() <= b.abs() / 64.0, "{a} {b}");
        }
    }
    let positions = [3_i64, 4, 9];
    let places = positions.as_ptr().expose_provenance();
    let positions = operand(places, Code::I64, &[3], &[1]);
    for window in [None, Some(2)] {
        let mut mask = vec![1.0_f32; 3 * 8];
        let to = mask.as_mut_ptr().expose_provenance();
        let out = operand(to, Code::F32, &[1, 1, 3, 8], &[24, 24, 8, 1]);
        assert_eq!(
            Layers::attention_mask(out, positions, window),
            Status::Done
        );
        for (at, &value) in mask.iter().enumerate() {
            let (query, key) = ([3, 4, 9][at / 8], at % 8);
            let reached =
                key <= query && window.is_none_or(|w| key + w > query);
            let expected = if reached {
                0.0
            } else {
                f32::from_bits(0xff7f_0000)
            };
            assert_eq!(value, expected, "{at} {window:?}");
        }
    }
    let turned: Vec<u16> = (0..3 * 2 * 8).map(|at| value(at, 13)).collect();
    let matrices: Vec<u16> = (0..3 * 4 * 4).map(|at| value(at, 7)).collect();
    let turned_apart = spread(&turned);
    let pairs =
        operand(at(&matrices), Code::Bf16, &[3, 4, 2, 2], &[16, 4, 2, 1]);
    let heads = |values: &[u16], step: isize| {
        operand(
            at(values),
            Code::Bf16,
            &[3, 2, 8],
            &[16 * step, 8 * step, step],
        )
    };
    for interleaved in [false, true] {
        let mut lined_out = vec![0_u16; 48];
        let mut apart_out = vec![0_u16; 48];
        let turn = |y: &mut [u16], z| {
            let to = y.as_mut_ptr().expose_provenance();
            let y = operand(to, Code::Bf16, &[3, 2, 8], &[16, 8, 1]);
            match interleaved {
                true => Layers::rotary::<{ Pairing::Interleaved }>(y, z, pairs),
                false => Layers::rotary::<{ Pairing::Halves }>(y, z, pairs),
            }
        };
        assert_eq!(turn(&mut lined_out, heads(&turned, 1)), Status::Done);
        assert_eq!(turn(&mut apart_out, heads(&turned_apart, 2)), Status::Done);
        assert_eq!(lined_out, apart_out);
    }
    let long: Vec<u16> = (0..3 * 2 * 64).map(|at| value(at, 13)).collect();
    let long_apart = spread(&long);
    let turns: Vec<u16> = (0..3 * 32 * 4).map(|at| value(at, 7)).collect();
    let long_pairs =
        operand(at(&turns), Code::Bf16, &[3, 32, 2, 2], &[128, 4, 2, 1]);
    for interleaved in [false, true] {
        let mut outs = [vec![0_u16; 384], vec![0_u16; 384]];
        for (lane, out) in outs.iter_mut().enumerate() {
            let step = 1 + isize::from(lane == 1);
            let source = if lane == 0 { &long } else { &long_apart };
            let z = operand(
                at(source),
                Code::Bf16,
                &[3, 2, 64],
                &[128 * step, 64 * step, step],
            );
            let to = out.as_mut_ptr().expose_provenance();
            let y = operand(to, Code::Bf16, &[3, 2, 64], &[128, 64, 1]);
            let done = match interleaved {
                true => {
                    Layers::rotary::<{ Pairing::Interleaved }>(y, z, long_pairs)
                }
                false => {
                    Layers::rotary::<{ Pairing::Halves }>(y, z, long_pairs)
                }
            };
            assert_eq!(done, Status::Done);
        }
        assert_eq!(outs[0], outs[1], "{interleaved}");
    }
    let cache: Vec<u16> = (0..10 * 4 * 4).map(|at| value(at, 11)).collect();
    let queries: Vec<u16> = (0..3 * 16).map(|at| value(at, 17)).collect();
    let keys: Vec<u16> = (0..3 * 8).map(|at| value(at, 23)).collect();
    let apart = [spread(&queries), spread(&keys)];
    for (interleaved, rotary) in [(false, 6), (true, 6), (false, 8), (true, 8)]
    {
        let pairs = rotary / 2;
        let p = isize::try_from(pairs).unwrap_or(1);
        let table = operand(
            at(&cache),
            Code::Bf16,
            &[10, pairs, 2, 2],
            &[4 * p, 4, 2, 1],
        );
        let mut outs = [0, 1].map(|_| [vec![0_u16; 48], vec![0_u16; 24]]);
        for (lane, [query_out, key_out]) in outs.iter_mut().enumerate() {
            let step = 1 + isize::from(lane == 1);
            let [q, k] = match lane {
                0 => [&queries, &keys],
                _ => [&apart[0], &apart[1]],
            };
            let query =
                operand(at(q), Code::Bf16, &[3, 16], &[16 * step, step]);
            let key = operand(at(k), Code::Bf16, &[3, 8], &[8 * step, step]);
            let to = query_out.as_mut_ptr().expose_provenance();
            let query_y = operand(to, Code::Bf16, &[3, 16], &[16, 1]);
            let to = key_out.as_mut_ptr().expose_provenance();
            let key_y = operand(to, Code::Bf16, &[3, 8], &[8, 1]);
            let done = match interleaved {
                true => Layers::rotary_embedding::<{ Pairing::Interleaved }>(
                    query_y, key_y, positions, query, key, table, 8, rotary,
                ),
                false => Layers::rotary_embedding::<{ Pairing::Halves }>(
                    query_y, key_y, positions, query, key, table, 8, rotary,
                ),
            };
            assert_eq!(done, Status::Done);
        }
        assert_eq!(outs[0], outs[1], "{interleaved} {rotary}");
    }
    let waves: [Vec<u16>; 2] =
        [3, 5].map(|by| (0..12).map(|at| value(at, by)).collect());
    let [cos, sin] = waves
        .each_ref()
        .map(|wave| operand(at(wave), Code::Bf16, &[1, 3, 4], &[12, 4, 1]));
    let x = |values: &[u16], step: isize| {
        operand(
            at(values),
            Code::Bf16,
            &[1, 2, 3, 8],
            &[48 * step, 24 * step, 8 * step, step],
        )
    };
    let mut lined_out = vec![0_u16; 48];
    let mut apart_out = vec![0_u16; 48];
    let rows = |values: &mut [u16]| {
        let to = values.as_mut_ptr().expose_provenance();
        operand(to, Code::Bf16, &[1, 2, 3, 8], &[48, 24, 8, 1])
    };
    assert_eq!(
        Layers::rotary_cos_sin(rows(&mut lined_out), x(&turned, 1), cos, sin),
        Status::Done
    );
    assert_eq!(
        Layers::rotary_cos_sin(
            rows(&mut apart_out),
            x(&turned_apart, 2),
            cos,
            sin
        ),
        Status::Done
    );
    assert_eq!(lined_out, apart_out);
    let logits: Vec<u16> = (0..3 * 32).map(|at| value(at * 7, 19)).collect();
    let logits_apart = spread(&logits);
    let mut routes = [[0_u16; 12]; 2];
    let mut places = [[0_i64; 12]; 2];
    for (lane, (step, values)) in
        [(1, &logits), (2, &logits_apart)].into_iter().enumerate()
    {
        let from =
            operand(at(values), Code::Bf16, &[3, 32], &[32 * step, step]);
        let weights = routes[lane].as_mut_ptr().expose_provenance();
        let weights = operand(weights, Code::Bf16, &[3, 4], &[4, 1]);
        let chosen = places[lane].as_mut_ptr().expose_provenance();
        let chosen = operand(chosen, Code::I64, &[3, 4], &[4, 1]);
        assert_eq!(Layers::route_experts(weights, chosen, from), Status::Done);
    }
    assert_eq!(routes[0], routes[1]);
    assert_eq!(places[0], places[1]);
    // Logits of bits across their whole range (NaN, the infinities, both
    // zeros) over 40 rows: the road answers the bits of the composition.
    let logits: Vec<u16> = (0..40 * 32_u32)
        .map(|at| {
            u16::try_from(at.wrapping_mul(0x9e37_79b9) >> 16).unwrap_or(0)
        })
        .collect();
    let logits_apart = spread(&logits);
    let mut routes = [[0_u16; 160]; 2];
    let mut places = [[0_i64; 160]; 2];
    for (lane, (step, values)) in
        [(1, &logits), (2, &logits_apart)].into_iter().enumerate()
    {
        let from =
            operand(at(values), Code::Bf16, &[40, 32], &[32 * step, step]);
        let weights = routes[lane].as_mut_ptr().expose_provenance();
        let weights = operand(weights, Code::Bf16, &[40, 4], &[4, 1]);
        let chosen = places[lane].as_mut_ptr().expose_provenance();
        let chosen = operand(chosen, Code::I64, &[40, 4], &[4, 1]);
        assert_eq!(Layers::route_experts(weights, chosen, from), Status::Done);
    }
    assert_eq!(routes[0], routes[1]);
    assert_eq!(places[0], places[1]);
    // I32 places, the form the router of GPT-OSS writes, a row at a time.
    let mut route = [0_u16; 160];
    let mut place = [0_i32; 160];
    let from = operand(at(&logits), Code::Bf16, &[40, 32], &[32, 1]);
    let weights = route.as_mut_ptr().expose_provenance();
    let weights = operand(weights, Code::Bf16, &[40, 4], &[4, 1]);
    let chosen = place.as_mut_ptr().expose_provenance();
    let chosen = operand(chosen, Code::I32, &[40, 4], &[4, 1]);
    assert_eq!(Layers::route_experts(weights, chosen, from), Status::Done);
    assert_eq!(route, routes[1]);
    assert_eq!(place.map(i64::from), places[1]);
    let frequencies: Vec<f32> =
        (0..8).map(|at| 1.0 / (1.5_f32).powi(at)).collect();
    let inv_freq = operand(
        frequencies.as_ptr().expose_provenance(),
        Code::F32,
        &[8],
        &[1],
    );
    let places = [0_i64, 7, 300];
    let places = operand(
        places.as_ptr().expose_provenance(),
        Code::I64,
        &[1, 3],
        &[3, 1],
    );
    let mut tables = [[0_u16; 48]; 4];
    for (lane, step) in [1_isize, 2].into_iter().enumerate() {
        let [cos, sin] = [2 * lane, 2 * lane + 1].map(|at| {
            let to = tables[at].as_mut_ptr().expose_provenance();
            operand(to, Code::Bf16, &[1, 3, 8], &[24 * step, 8 * step, step])
        });
        assert_eq!(
            Layers::rotary_tables(cos, sin, places, inv_freq, 1.25),
            Status::Done
        );
    }
    for table in 0..2 {
        let apart: Vec<u16> =
            tables[2 + table].iter().step_by(2).copied().collect();
        assert_eq!(tables[table][..24], apart[..]);
    }
    let halves: [Vec<u16>; 2] = [0, 1]
        .map(|part| (0..5 * 3 * 40).map(|at| value(at + part, 29)).collect());
    let mut joined = vec![0_u16; 5 * 3 * 80];
    let to = joined.as_mut_ptr().expose_provenance();
    let out = operand(to, Code::Bf16, &[1, 5, 3, 80], &[1200, 240, 80, 1]);
    let parts = halves.each_ref().map(|half| {
        operand(at(half), Code::Bf16, &[1, 5, 3, 40], &[600, 120, 40, 1])
    });
    assert_eq!(Cats::cat(out, &parts, 3), Status::Done);
    for (at, &bits) in joined.iter().enumerate() {
        let (row, channel) = (at / 80, at % 80);
        assert_eq!(bits, halves[channel / 40][row * 40 + channel % 40]);
    }
    let sink_logits: Vec<u16> = (0..3).map(|at| value(at, 7)).collect();
    for positions in [1_usize, 2] {
        let scores: Vec<u16> =
            (0..3 * positions * 5).map(|at| value(at, 13)).collect();
        let mut combined = vec![0_u16; 3 * positions * 6];
        let to = combined.as_mut_ptr().expose_provenance();
        let p = isize::try_from(positions).unwrap_or(1);
        let out = operand(
            to,
            Code::Bf16,
            &[1, 3, positions, 6],
            &[18 * p, 6 * p, 6, 1],
        );
        let scored = operand(
            at(&scores),
            Code::Bf16,
            &[1, 3, positions, 5],
            &[15 * p, 5 * p, 5, 1],
        );
        let sunk = operand(
            at(&sink_logits),
            Code::Bf16,
            &[1, 3, positions, 1],
            &[3, 1, 0, 1],
        );
        assert_eq!(Cats::cat(out, &[scored, sunk], 3), Status::Done);
        for (at, &bits) in combined.iter().enumerate() {
            let (row, key) = (at / 6, at % 6);
            let expected = match key {
                5 => sink_logits[row / positions],
                _ => scores[row * 5 + key],
            };
            assert_eq!(bits, expected, "{positions} {at}");
        }
    }
    // A copy into one column of rows apart: each element into its own row.
    for code in [Code::Bf16, Code::F32] {
        let sinks: Vec<f32> = (0..4)
            .map(|at| 1.0 + f32::from(u8::try_from(at).unwrap_or(0)))
            .collect();
        let halves: Vec<u16> = sinks
            .iter()
            .map(|it| u16::try_from(it.to_bits() >> 16).unwrap_or(0))
            .collect();
        let from = match code {
            Code::Bf16 => {
                operand(at(&halves), Code::Bf16, &[1, 4, 1, 1], &[4, 1, 1, 1])
            }
            _ => operand(
                sinks.as_ptr().expose_provenance(),
                Code::F32,
                &[1, 4, 1, 1],
                &[4, 1, 1, 1],
            ),
        };
        let mut rows = vec![0_u16; 4 * 6];
        let to = rows.as_mut_ptr().expose_provenance() + 5 * 2;
        let column = operand(to, Code::Bf16, &[1, 4, 1, 1], &[24, 6, 6, 1]);
        assert_eq!(
            Copies::<{ Rounding::Kept }>::copy(column, from),
            Status::Done
        );
        let placed: Vec<u16> = (0..4).map(|row| rows[row * 6 + 5]).collect();
        assert_eq!(placed, halves, "{code:?} {rows:?}");
    }
    // The sinks attention: BF16 sinks take the joined softmax road, the same
    // values in binary32 the join and the softmax of the composition.
    let sink_halves: Vec<u16> = (0..4).map(|at| value(at + 3, 5)).collect();
    let sink_singles: Vec<f32> = sink_halves
        .iter()
        .map(|&bits| f32::from_bits(u32::from(bits) << 16))
        .collect();
    for (positions, end) in [(1_usize, 5_usize), (3, 17), (2, 40)] {
        let [p, e] =
            [positions, end].map(|it| isize::try_from(it).unwrap_or(1));
        let queries: Vec<u16> =
            (0..4 * positions * 8).map(|at| value(at, 11)).collect();
        let keys: Vec<u16> =
            (0..4 * end * 8).map(|at| value(at * 3, 13)).collect();
        let values: Vec<u16> =
            (0..4 * end * 8).map(|at| value(at * 5, 17)).collect();
        let mask = vec![0_u16; positions * end];
        let query = operand(
            at(&queries),
            Code::Bf16,
            &[1, 4, positions, 8],
            &[32 * p, 8 * p, 8, 1],
        );
        let key = operand(
            at(&keys),
            Code::Bf16,
            &[1, 4, end, 8],
            &[32 * e, 8 * e, 8, 1],
        );
        let value = operand(
            at(&values),
            Code::Bf16,
            &[1, 4, end, 8],
            &[32 * e, 8 * e, 8, 1],
        );
        let mask = operand(
            at(&mask),
            Code::Bf16,
            &[1, 1, positions, end],
            &[p * e, p * e, e, 1],
        );
        let halves = operand(at(&sink_halves), Code::Bf16, &[4], &[1]);
        let singles = operand(
            sink_singles.as_ptr().expose_provenance(),
            Code::F32,
            &[4],
            &[1],
        );
        let mut outs = [0, 1].map(|_| vec![0_u16; positions * 4 * 8]);
        for (out, sinks) in outs.iter_mut().zip([halves, singles]) {
            let to = out.as_mut_ptr().expose_provenance();
            let y = operand(
                to,
                Code::Bf16,
                &[1, positions, 4, 8],
                &[32 * p, 32, 8, 1],
            );
            assert_eq!(
                Layers::attention_sinks(
                    y, query, key, value, mask, 0.35, sinks
                ),
                Status::Done
            );
        }
        assert_eq!(outs[0], outs[1], "{positions} {end}");
        // One sink a row of each head, each row the sink of its head: the
        // bits of the sink a head.
        let rows: Vec<u16> =
            (0..4 * positions).map(|at| sink_halves[at / positions]).collect();
        let sinks = operand(at(&rows), Code::Bf16, &[4, positions], &[p, 1]);
        let mut out = vec![0_u16; positions * 4 * 8];
        let to = out.as_mut_ptr().expose_provenance();
        let y =
            operand(to, Code::Bf16, &[1, positions, 4, 8], &[32 * p, 32, 8, 1]);
        assert_eq!(
            Layers::attention_sinks_rows(
                y, query, key, value, mask, 0.35, sinks
            ),
            Status::Done
        );
        assert_eq!(out, outs[0], "rows {positions} {end}");
    }
    let sinks: Vec<u16> = (0..4).map(|at| value(at, 5)).collect();
    for positions in [1_usize, 5] {
        let keys = 37;
        let mut scores: Vec<u16> =
            (0..4 * positions * keys).map(|at| value(at, 13)).collect();
        for at in (0..scores.len()).step_by(7) {
            scores[at] = 0xff80;
        }
        for at in (3..scores.len()).step_by(11) {
            scores[at] = 0xffc1;
        }
        let scores_apart = spread(&scores);
        let mut joined = [0, 1].map(|_| vec![0_u16; 4 * positions * 38]);
        for (lane, out) in joined.iter_mut().enumerate() {
            let step = 1 + isize::from(lane == 1);
            let source = if lane == 0 { &scores } else { &scores_apart };
            let [p, k] =
                [positions, keys].map(|it| isize::try_from(it).unwrap_or(1));
            let scored = operand(
                at(source),
                Code::Bf16,
                &[1, 4, positions, keys],
                &[4 * p * k * step, p * k * step, k * step, step],
            );
            let sunk = operand(at(&sinks), Code::Bf16, &[4], &[1])
                .view(&[1, 4, 1, 1])
                .expand(&[1, 4, positions, 1]);
            let to = out.as_mut_ptr().expose_provenance();
            let y = operand(
                to,
                Code::Bf16,
                &[1, 4, positions, keys + 1],
                &[4 * p * (k + 1), p * (k + 1), k + 1, 1],
            );
            assert_eq!(Cats::cat(y, &[scored, sunk], 3), Status::Done);
        }
        for (at, &bits) in joined[0].iter().enumerate() {
            let (row, key) = (at / (keys + 1), at % (keys + 1));
            let expected = match key == keys {
                true => sinks[row / positions],
                false => scores[row * keys + key],
            };
            assert_eq!(bits, expected, "{positions} {at}");
        }
        assert_eq!(joined[0], joined[1], "{positions}");
    }
    let (columns, depth) = (16_usize, 64_usize);
    let codes: Vec<u8> = (0..columns * depth / 2)
        .map(|at| u8::try_from(at * 37 % 251).unwrap_or(0))
        .collect();
    let exponents: Vec<u8> = (0..columns * depth / 32)
        .map(|at| 120 + u8::try_from(at % 9).unwrap_or(0))
        .collect();
    let bias = vec![0_u16; columns];
    let tokens: Vec<u16> = (0..33 * depth).map(|at| value(at, 31)).collect();
    let blocks =
        operand(at_bytes(&codes), Code::E2m1, &[depth, columns], &[1, 64]);
    let scales =
        operand(at_bytes(&exponents), Code::E8m0, &[2, columns], &[1, 2]);
    let gains = operand(at(&bias), Code::Bf16, &[columns], &[1]);
    let mut projected = [vec![0_u16; columns], vec![0_u16; 33 * columns]];
    for (rows, y) in [1_usize, 33].into_iter().zip(&mut projected) {
        let x = operand(at(&tokens), Code::Bf16, &[rows, depth], &[64, 1]);
        let to = y.as_mut_ptr().expose_provenance();
        let out = operand(to, Code::Bf16, &[rows, columns], &[16, 1]);
        assert_eq!(
            Layers::expert_linear(out, x, blocks, scales, gains),
            Status::Done
        );
    }
    for (&a, &b) in projected[0].iter().zip(&projected[1]) {
        let (a, b) = (wide(a), wide(b));
        assert!((a - b).abs() <= b.abs() / 64.0 + 1.0e-30, "{a} {b}");
    }
    // Nine rows (a group of eight and a lone row of the next) on the road
    // answer each row's bits as that row alone does.
    let mut nine = vec![0_u16; 9 * columns];
    let x = operand(at(&tokens), Code::Bf16, &[9, depth], &[64, 1]);
    let to = nine.as_mut_ptr().expose_provenance();
    let out = operand(to, Code::Bf16, &[9, columns], &[16, 1]);
    assert_eq!(
        Layers::expert_linear(out, x, blocks, scales, gains),
        Status::Done
    );
    for (row, expected) in nine.chunks(columns).enumerate() {
        let mut alone = vec![0_u16; columns];
        let x = operand(
            at(&tokens[row * depth..]),
            Code::Bf16,
            &[1, depth],
            &[64, 1],
        );
        let to = alone.as_mut_ptr().expose_provenance();
        let out = operand(to, Code::Bf16, &[1, columns], &[16, 1]);
        assert_eq!(
            Layers::expert_linear(out, x, blocks, scales, gains),
            Status::Done
        );
        assert_eq!(alone, expected, "{row}");
    }
    let (width, inputs) = (64_usize, 256_usize);
    let eights: Vec<u8> = (0..width * inputs)
        .map(|at| {
            (u8::try_from(at * 53 % 239).unwrap_or(0) & 0x7e)
                ^ (0x80 * u8::from(at % 3 == 0))
        })
        .collect();
    let gains: Vec<f32> = (0..2 * 2)
        .map(|at| 0.5 + 0.25 * f32::from(u8::try_from(at).unwrap_or(0)))
        .collect();
    let weight =
        operand(at_bytes(&eights), Code::F8e4m3, &[width, inputs], &[256, 1]);
    let scale = operand(
        gains.as_ptr().expose_provenance(),
        Code::F32,
        &[2, 2],
        &[2, 1],
    );
    let features: Vec<u16> = (0..33 * inputs).map(|at| value(at, 31)).collect();
    let mut linear = [vec![0_u16; width], vec![0_u16; 33 * width]];
    for (rows, y) in [1_usize, 33].into_iter().zip(&mut linear) {
        let input =
            operand(at(&features), Code::Bf16, &[rows, inputs], &[256, 1]);
        let to = y.as_mut_ptr().expose_provenance();
        let out = operand(to, Code::Bf16, &[rows, width], &[64, 1]);
        assert_eq!(Layers::linear_fp8(out, input, weight, scale), Status::Done);
    }
    for (&a, &b) in linear[0].iter().zip(&linear[1]) {
        let (a, b) = (wide(a), wide(b));
        assert!((a - b).abs() <= b.abs() / 32.0 + 1.0e-3, "{a} {b}");
    }
    let steps: Vec<u16> = (0..2 * 3 * 4).map(|at| value(at, 23)).collect();
    let steps_apart = spread(&steps);
    let places = [3_i64, 1, -1];
    let places =
        operand(places.as_ptr().expose_provenance(), Code::I64, &[3], &[1]);
    let mut caches = [[0_u16; 48]; 4];
    for (lane, step) in [1_isize, 2].into_iter().enumerate() {
        let source = match step {
            1 => &steps,
            _ => &steps_apart,
        };
        let step_view = operand(
            at(source),
            Code::Bf16,
            &[1, 2, 3, 4],
            &[24 * step, 12 * step, 4 * step, step],
        );
        let [keys, values] = [2 * lane, 2 * lane + 1].map(|at| {
            let to = caches[at].as_mut_ptr().expose_provenance();
            operand(to, Code::Bf16, &[1, 2, 6, 4], &[48, 24, 4, 1])
        });
        assert_eq!(
            Layers::cache_update(keys, values, 2, places, step_view, step_view),
            Status::Done
        );
    }
    assert_eq!(caches[0], caches[2]);
    assert_eq!(caches[1], caches[3]);
    assert_eq!(caches[0][4 * 3..4 * 4], steps[..4]);
    assert_eq!(caches[0][4 * 5..4 * 6], steps[8..12]);
    let attention: Vec<u16> = (0..2 * 3 * 5).map(|at| value(at, 11)).collect();
    let values: Vec<u16> = (0..2 * 5 * 20).map(|at| value(at, 17)).collect();
    let values_apart = spread(&values);
    let weights =
        operand(at(&attention), Code::Bf16, &[1, 2, 3, 5], &[30, 15, 5, 1]);
    let mut attended = [[0_u16; 120]; 2];
    for (lane, step) in [1_isize, 2].into_iter().enumerate() {
        let source = match step {
            1 => &values,
            _ => &values_apart,
        };
        let value = operand(
            at(source),
            Code::Bf16,
            &[1, 2, 5, 20],
            &[200 * step, 100 * step, 20 * step, step],
        );
        let to = attended[lane].as_mut_ptr().expose_provenance();
        let y = operand(to, Code::Bf16, &[1, 3, 2, 20], &[120, 40, 20, 1]);
        assert_eq!(Layers::attend_values(y, weights, value), Status::Done);
    }
    assert_eq!(attended[0], attended[1]);
    let grouped = operand(
        at(&attention),
        Code::Bf16,
        &[1, 2, 3, 1, 5],
        &[30, 15, 5, 5, 1],
    );
    let mut flat = [[0_u16; 120]; 2];
    for (lane, step) in [1_isize, 2].into_iter().enumerate() {
        let source = match step {
            1 => &values,
            _ => &values_apart,
        };
        let value = operand(
            at(source),
            Code::Bf16,
            &[1, 2, 1, 5, 20],
            &[200 * step, 100 * step, 0, 20 * step, step],
        );
        let to = flat[lane].as_mut_ptr().expose_provenance();
        let y = operand(to, Code::Bf16, &[1, 1, 6, 20], &[120, 120, 20, 1]);
        assert_eq!(Layers::attend_values(y, grouped, value), Status::Done);
    }
    assert_eq!(flat[0], flat[1]);
    let shared = operand(
        at(&attention),
        Code::Bf16,
        &[1, 1, 6, 1, 5],
        &[30, 30, 5, 5, 1],
    );
    let mut wide = [[0_u16; 120]; 2];
    for (lane, step) in [1_isize, 2].into_iter().enumerate() {
        let source = match step {
            1 => &values,
            _ => &values_apart,
        };
        let value = operand(
            at(source),
            Code::Bf16,
            &[1, 1, 1, 5, 20],
            &[200 * step, 100 * step, 0, 20 * step, step],
        );
        let to = wide[lane].as_mut_ptr().expose_provenance();
        let y = operand(to, Code::Bf16, &[1, 1, 6, 20], &[120, 120, 20, 1]);
        assert_eq!(Layers::attend_values(y, shared, value), Status::Done);
    }
    assert_eq!(wide[0], wide[1]);
    let many: Vec<u16> = (0..2 * 200).map(|at| value(at * 3, 23)).collect();
    let deep: Vec<u16> = (0..200 * 20).map(|at| value(at, 19)).collect();
    let deep_apart = spread(&deep);
    let long = operand(
        at(&many),
        Code::Bf16,
        &[1, 1, 2, 1, 200],
        &[400, 400, 200, 200, 1],
    );
    let mut summed = [[0_u16; 40]; 2];
    for (lane, step) in [1_isize, 2].into_iter().enumerate() {
        let source = if lane == 0 { &deep } else { &deep_apart };
        let value = operand(
            at(source),
            Code::Bf16,
            &[1, 1, 1, 200, 20],
            &[4000 * step, 4000 * step, 0, 20 * step, step],
        );
        let to = summed[lane].as_mut_ptr().expose_provenance();
        let y = operand(to, Code::Bf16, &[1, 1, 2, 20], &[40, 40, 20, 1]);
        assert_eq!(Layers::attend_values(y, long, value), Status::Done);
    }
    assert_eq!(summed[0], summed[1]);
    let mut apart = Vec::new();
    let shapes = [(1_usize, 20_usize), (7, 20), (8, 20), (7, 64), (8, 64)];
    for (per, width) in shapes {
        for positions in [1_usize, 2, 7, 8, 9, 64, 128, 160, 512] {
            for keys in [5_usize, 128, 300] {
                let rows = per * positions;
                let weights: Vec<u16> =
                    (0..rows * keys).map(|at| value(at * 3, 23)).collect();
                let values: Vec<u16> =
                    (0..keys * width).map(|at| value(at, 19)).collect();
                let [p, k, n, w] = [per, positions, keys, width]
                    .map(|it| isize::try_from(it).unwrap_or(1));
                let shares = operand(
                    at(&weights),
                    Code::Bf16,
                    &[1, 1, per, positions, keys],
                    &[n * k * p, n * k * p, n * k, n, 1],
                );
                // The value and the weights lined in both lanes: the road
                // declines the spread `y` of the second lane alone, so its
                // composition reads the operands the road reads.
                let value = operand(
                    at(&values),
                    Code::Bf16,
                    &[1, 1, 1, keys, width],
                    &[w * n, w * n, 0, w, 1],
                );
                let mut outs =
                    [1, 2].map(|step| vec![0_u16; step * rows * width]);
                for (lane, out) in outs.iter_mut().enumerate() {
                    let step = 1 + isize::from(lane == 1);
                    let to = out.as_mut_ptr().expose_provenance();
                    let y = operand(
                        to,
                        Code::Bf16,
                        &[1, positions, per, width],
                        &[w * p * k * step, w * p * step, w * step, step],
                    );
                    assert_eq!(
                        Layers::attend_values(y, shares, value),
                        Status::Done
                    );
                }
                let body: Vec<u16> =
                    outs[1].iter().step_by(2).copied().collect();
                if outs[0] != body {
                    apart.push((per, width, positions, keys));
                }
            }
        }
    }
    assert_eq!(apart, Vec::new());
    // The grouped attention of Qwen: two KV heads of seven query heads, the
    // value a slice of a cache of more places, broadcast over the group.
    let (kv, per, width, capacity) = (2_usize, 7_usize, 64_usize, 300_usize);
    let cache: Vec<u16> =
        (0..kv * capacity * width).map(|at| value(at, 29)).collect();
    for positions in [1_usize, 128] {
        for keys in [128_usize, 129, 200, 256] {
            let rows = kv * per * positions;
            let weights: Vec<u16> =
                (0..rows * keys).map(|at| value(at * 5, 31)).collect();
            let [p, k, n, w, c] = [per, positions, keys, width, capacity]
                .map(|it| isize::try_from(it).unwrap_or(1));
            let shares = operand(
                at(&weights),
                Code::Bf16,
                &[1, kv, per, positions, keys],
                &[2 * p * k * n, p * k * n, k * n, n, 1],
            );
            let value = operand(
                at(&cache),
                Code::Bf16,
                &[1, kv, 1, keys, width],
                &[2 * c * w, c * w, 0, w, 1],
            );
            let mut outs = [1, 2].map(|step| vec![0_u16; step * rows * width]);
            for (lane, out) in outs.iter_mut().enumerate() {
                let step = 1 + isize::from(lane == 1);
                let to = out.as_mut_ptr().expose_provenance();
                let y = operand(
                    to,
                    Code::Bf16,
                    &[1, positions, kv * per, width],
                    &[2 * w * p * k * step, 2 * w * p * step, w * step, step],
                );
                assert_eq!(
                    Layers::attend_values(y, shares, value),
                    Status::Done
                );
            }
            let body: Vec<u16> = outs[1].iter().step_by(2).copied().collect();
            assert_eq!(outs[0], body, "{positions} {keys}");
        }
    }
    // Bits of every finite BF16 kind (subnormals, zeros of both signs,
    // tiny and large sizes) from one linear congruence.
    let mut seed = 0x2545_f491_u32;
    let mut bits = |count: usize, bound: u16| -> Vec<u16> {
        (0..count)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let raw = u16::try_from(seed >> 16).unwrap_or(0);
                let size = (raw & 0x7fff) % bound;
                (raw & 0x8000) | size
            })
            .collect()
    };
    let mut parted = Vec::new();
    for (per, positions) in [1_usize, 2, 8, 9, 128]
        .into_iter()
        .map(|positions| (per, positions))
        .chain([(8, 1), (8, 8)])
    {
        for keys in [16_usize, 17, 32, 128, 129, 256] {
            let rows = kv * per * positions;
            // Weights below 1 in size, values below 2^16.
            let weights = bits(rows * keys, 0x3f80);
            let cache = bits(kv * capacity * width, 0x4780);
            let [p, k, n, w, c] = [per, positions, keys, width, capacity]
                .map(|it| isize::try_from(it).unwrap_or(1));
            let shares = operand(
                at(&weights),
                Code::Bf16,
                &[1, kv, per, positions, keys],
                &[2 * p * k * n, p * k * n, k * n, n, 1],
            );
            let value = operand(
                at(&cache),
                Code::Bf16,
                &[1, kv, 1, keys, width],
                &[2 * c * w, c * w, 0, w, 1],
            );
            let mut outs = [1, 2].map(|step| vec![0_u16; step * rows * width]);
            for (lane, out) in outs.iter_mut().enumerate() {
                let step = 1 + isize::from(lane == 1);
                let to = out.as_mut_ptr().expose_provenance();
                let y = operand(
                    to,
                    Code::Bf16,
                    &[1, positions, kv * per, width],
                    &[2 * w * p * k * step, 2 * w * p * step, w * step, step],
                );
                assert_eq!(
                    Layers::attend_values(y, shares, value),
                    Status::Done
                );
            }
            let body: Vec<u16> = outs[1].iter().step_by(2).copied().collect();
            let first = (0..body.len()).find(|&at| outs[0][at] != body[at]);
            if let Some(at) = first {
                parted.push((positions, keys, at, outs[0][at], body[at]));
            }
        }
    }
    assert_eq!(parted, Vec::new());
    // Weights whose rows lie one element past the keys apart, as the scores
    // of a join of sinks: the composition sums them on its panel road, the
    // road in ascending order.
    for keys in [32_usize, 128] {
        let positions = 128_usize;
        let (rows, pitch) = (kv * per * positions, keys + 1);
        let weights = bits(rows * pitch, 0x3f80);
        let cache = bits(kv * capacity * width, 0x4780);
        let [p, k, n, w, c] = [per, positions, pitch, width, capacity]
            .map(|it| isize::try_from(it).unwrap_or(1));
        let shares = operand(
            at(&weights),
            Code::Bf16,
            &[1, kv, per, positions, keys],
            &[2 * p * k * n, p * k * n, k * n, n, 1],
        );
        let value = operand(
            at(&cache),
            Code::Bf16,
            &[1, kv, 1, keys, width],
            &[2 * c * w, c * w, 0, w, 1],
        );
        let mut outs = [1, 2].map(|step| vec![0_u16; step * rows * width]);
        for (lane, out) in outs.iter_mut().enumerate() {
            let step = 1 + isize::from(lane == 1);
            let to = out.as_mut_ptr().expose_provenance();
            let y = operand(
                to,
                Code::Bf16,
                &[1, positions, kv * per, width],
                &[2 * w * p * k * step, 2 * w * p * step, w * step, step],
            );
            assert_eq!(Layers::attend_values(y, shares, value), Status::Done);
        }
        let body: Vec<u16> = outs[1].iter().step_by(2).copied().collect();
        assert_eq!(outs[0], body, "pitch {keys}");
    }
}

/// The address of `values` as a guest address.
#[cfg(feature = "alloc")]
fn at_bytes(values: &[u8]) -> usize {
    values.as_ptr().expose_provenance()
}

/// The layers of Llama-3.1-8B as its decoder passes them: the attention of
/// eight key heads of four query heads each over heads of 128 channels (the
/// query `[1, positions, 4096]` viewed `[1, 8, 4, positions, 128]`, the cache
/// `[1, 8, capacity, 128]` sliced to `end` places and unsqueezed, the mask
/// `[1, 1, positions, end]` unsqueezed, `y` `[1, positions, 32, 128]`), the
/// llama3 inverse frequencies of its configuration and their matrices.
#[cfg(feature = "alloc")]
#[test]
fn test_layers_llama() {
    let (kv, groups, width, capacity) = (8_usize, 4_usize, 128_usize, 16_usize);
    let heads = kv * groups;
    let value = |at: usize| {
        brain(f32::from(u8::try_from(at % 13).unwrap_or(0)) * 0.125 - 0.75)
    };
    let at = |values: &[u16]| values.as_ptr().expose_provenance();
    for (positions, end) in [(1_usize, 7_usize), (3, 7), (3, 3)] {
        let query: Vec<u16> =
            (0..positions * heads * width).map(value).collect();
        let cache: Vec<u16> =
            (0..kv * capacity * width).map(|at| value(at * 7)).collect();
        let mask = vec![0_u16; positions * end];
        let mut y = vec![0_u16; positions * heads * width];
        let [p, h, k, w, c, e] = [positions, heads, kv, width, capacity, end]
            .map(|it| isize::try_from(it).unwrap_or(1));
        let grouped = operand(
            at(&query),
            Code::Bf16,
            &[1, positions, heads * width],
            &[p * h * w, h * w, 1],
        )
        .view(&[1, positions, kv, groups, width])
        .permute(&[0, 2, 3, 1, 4]);
        let keys = operand(
            at(&cache),
            Code::Bf16,
            &[1, kv, capacity, width],
            &[k * c * w, c * w, w, 1],
        )
        .slice(2, 0, end, 1)
        .unsqueeze(2);
        let masks = operand(
            at(&mask),
            Code::Bf16,
            &[1, 1, positions, end],
            &[p * e, p * e, e, 1],
        )
        .unsqueeze(1);
        let out = operand(
            y.as_mut_ptr().expose_provenance(),
            Code::Bf16,
            &[1, positions, heads, width],
            &[p * h * w, h * w, w, 1],
        );
        let done = Layers::attention(out, grouped, keys, keys, masks, 0.088);
        assert_eq!(done, Status::Done, "{positions} {end}");
        // The scores of the flat heads `[1, 32, positions, end]` under the
        // grouped query and its grouped mask.
        let mut scores = vec![0_u16; heads * positions * end];
        let flat = operand(
            scores.as_mut_ptr().expose_provenance(),
            Code::Bf16,
            &[1, heads, positions, end],
            &[h * p * e, p * e, e, 1],
        );
        let done = Layers::attention_scores(flat, grouped, keys, masks, 0.088);
        assert_eq!(done, Status::Done, "scores {positions} {end}");
        // The scale and the mask of contiguous scores in one pass answer
        // the bits of their two zips over scores apart.
        let bias: Vec<u16> =
            (0..positions * end).map(|at| value(at * 11 + 3)).collect();
        let biased = operand(
            at(&bias),
            Code::Bf16,
            &[1, 1, positions, end],
            &[p * e, p * e, e, 1],
        )
        .unsqueeze(1);
        let mut apart = vec![0_u16; 2 * heads * positions * end];
        let spread = operand(
            apart.as_mut_ptr().expose_provenance(),
            Code::Bf16,
            &[1, heads, positions, end],
            &[2 * h * p * e, 2 * p * e, 2 * e, 2],
        );
        let flat = operand(
            scores.as_mut_ptr().expose_provenance(),
            Code::Bf16,
            &[1, heads, positions, end],
            &[h * p * e, p * e, e, 1],
        );
        for out in [flat, spread] {
            let done =
                Layers::attention_scores(out, grouped, keys, biased, 0.088);
            assert_eq!(done, Status::Done, "biased {positions} {end}");
        }
        let body: Vec<u16> = apart.iter().step_by(2).copied().collect();
        assert_eq!(scores, body, "biased {positions} {end}");
    }
    let mut inv_freq = vec![0.0_f32; width / 2];
    let frequencies = Operand::f32_mut(&mut inv_freq).shape(&[width / 2]);
    let done = Layers::rotary_frequencies_llama3(
        frequencies,
        width,
        500_000.0,
        8.0,
        1.0,
        4.0,
        8192.0,
    );
    assert_eq!(done, Status::Done);
    let mut cache = vec![0_u16; capacity * width * 2];
    let matrices = operand(
        cache.as_mut_ptr().expose_provenance(),
        Code::Bf16,
        &[capacity, width / 2, 2, 2],
        &[2 * 128, 4, 2, 1],
    );
    let frequencies = Operand::f32(&inv_freq).shape(&[width / 2]);
    assert_eq!(
        Layers::rotary_matrices(matrices, frequencies, 1.0),
        Status::Done
    );
}
