#![feature(adt_const_params)]

use ::core::{array::from_fn, str::FromStr};
use ::polyasm_plugin_dense::{
    Broadcasts, Copies, Fills, Folds, Integral, Maps, Name, Normalizes,
    Operand, Products, Puts, Selects, Takes, Zips,
    consts::{
        Binary, Code, Fold, Layer, NAMESPACE, Pairing, RANK, Rounding, Softmax,
        Status, Summation, Unary, Width,
    },
};
#[cfg(feature = "alloc")]
use ::polyasm_plugin_dense::{Layers, consts::Pooling};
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
