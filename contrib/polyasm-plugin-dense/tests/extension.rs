use ::core::str::FromStr;
use ::polyasm_plugin_dense::{
    __copy, __exp, __fold, __gemm, __map, __narrow, __softmax, __zip, Name,
    Operand,
    consts::{NAMESPACE, RANK, binary, code, fold, status, unary},
};

/// The operand at `address` over `extents` with `strides`.
fn operand(
    address: usize,
    encoding: u64,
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
        code::F32,
        &[3],
        &[1],
    ));
    let product = |y: Operand, encoding: u64, [x, w]: [usize; 2]| {
        let a = operand(x, encoding, &[2, 4], &[4, 1]);
        __gemm(y, a, operand(w, encoding, &[4, 3], &[1, 4]), bias, 1.0)
    };
    for (encoding, x, w) in [
        (
            code::BF16,
            xs.as_ptr().expose_provenance(),
            ws.as_ptr().expose_provenance(),
        ),
        (
            code::F32,
            x.as_ptr().expose_provenance(),
            weight.as_ptr().expose_provenance(),
        ),
    ] {
        let mut y = [0.0_f32; 6];
        let out = operand(
            y.as_mut_ptr().expose_provenance(),
            code::F32,
            &[2, 3],
            &[3, 1],
        );
        assert_eq!(product(out, encoding, [x, w]), status::DONE);
        assert_eq!(y, expected);
    }
    let mut y = [0.0_f64; 6];
    let out = operand(
        y.as_mut_ptr().expose_provenance(),
        code::F64,
        &[2, 3],
        &[3, 1],
    );
    let pair = [
        x.as_ptr().expose_provenance(),
        weight.as_ptr().expose_provenance(),
    ];
    assert_eq!(product(out, code::F32, pair), status::DONE);
    assert_eq!(y, expected.map(f64::from));
    let (a, b, mut c) = ([1_i32, 2, 3, 4], [5_i32, 6, 7, 8], [0_i32; 4]);
    let [a, b] = [
        a.as_ptr().expose_provenance(),
        b.as_ptr().expose_provenance(),
    ]
    .map(|at| operand(at, code::I32, &[2, 2], &[2, 1]));
    let y = operand(
        c.as_mut_ptr().expose_provenance(),
        code::I32,
        &[2, 2],
        &[2, 1],
    );
    assert_eq!(__gemm(y, a, b, None, 1.0), status::DONE);
    assert_eq!(c, [19, 22, 43, 50]);
    let short = Operand {
        extents: [3, 2, 1, 1, 1, 1],
        ..b
    };
    assert_eq!(__gemm(y, a, short, None, 1.0), status::SHAPE);
    assert_eq!(NAMESPACE.parse::<Name>(), Err(()));
    assert_eq!(Name::from_str("gemm"), Ok(Name::Gemm));
    assert_eq!(Name::from_str("map"), Ok(Name::Map));
    assert_eq!(Name::from_str("fold"), Ok(Name::Fold));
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
    let ops = [
        fold::SUM,
        fold::MEAN,
        fold::SUM_SQUARES,
        fold::MAX,
        fold::MIN,
        fold::ARG_MAX,
        fold::ARG_MIN,
    ];
    for op in ops {
        let mut ys = [[0.0_f32; 3]; 2];
        for (y, (x, stride)) in
            ys.iter_mut().zip([(&along, 1_isize), (&spread, 2)])
        {
            let at = x.as_ptr().expose_provenance();
            let x =
                operand(at, code::BF16, &[rows, width], &[37 * stride, stride]);
            let out = y.as_mut_ptr().expose_provenance();
            let to = operand(out, code::F32, &[rows, 1], &[1, 1]);
            assert_eq!(__fold(to, x, op, 0b10), status::DONE);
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
        (code::BF16, a.as_ptr().expose_provenance()),
        (code::F32, f.as_ptr().expose_provenance()),
    ];
    let ops = [
        (unary::SILU, 0.0),
        (unary::RSQRT, 0.0),
        (unary::POW_SCALAR, 2.0),
        (unary::POW_SCALAR, 1.7),
        (unary::SIN, 0.0),
        (unary::COS, 0.0),
        (unary::NEG, 0.0),
        (unary::EXP, 0.0),
        (unary::LOG, 0.0),
    ];
    for (encoding, at) in inputs {
        for (op, first) in ops {
            let mut ys =
                [vec![0_u16; rows * width], vec![0_u16; 2 * rows * width]];
            for (y, stride) in ys.iter_mut().zip([1_isize, 2]) {
                let out = y.as_mut_ptr().expose_provenance();
                let to = operand(
                    out,
                    code::BF16,
                    &[rows, width],
                    &[stride * 37, stride],
                );
                let x = operand(at, encoding, &[rows, width], &[37, 1]);
                assert_eq!(__map(to, x, op, first, 0.0), status::DONE);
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
        for (cells, alpha) in [(code::F32, 2.0), (code::BF16, 1.0)] {
            let [dot, panel] = gemm_pair([m, n, k], lined, cells, alpha);
            assert_eq!(dot, panel);
            assert!(panel.iter().any(|&cell| cell != 0));
        }
    }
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
                code::F32,
                &[heads, groups, 1, inner],
                &[stride(groups * inner), stride(inner), stride(inner), 1],
            );
            let a = operand(
                address(&q[..heads * groups * depth]),
                code::BF16,
                &[heads, groups, 1, depth],
                &[stride(groups * depth), stride(depth), stride(depth), 1],
            );
            let b = operand(
                address(&keys),
                code::BF16,
                &[heads, [1, groups][axis], depth, inner],
                &[stride(n * k), 0, strides[0], strides[1]],
            );
            assert_eq!(__gemm(out, a, b, None, 1.0), status::DONE);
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
    cells: u64,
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
            code::BF16,
            xw.as_ptr().expose_provenance(),
            ww.as_ptr().expose_provenance(),
        ),
        (
            code::F32,
            x.as_ptr().expose_provenance(),
            w.as_ptr().expose_provenance(),
        ),
    ];
    let bias: Vec<f32> = (0..n).map(|c| value(c, 1, 3)).collect();
    let bias =
        operand(bias.as_ptr().expose_provenance(), code::F32, &[n], &[1]);
    let [across, down] = [n, k].map(|extent| isize::try_from(extent).unwrap());
    for (y, (encoding, x, w)) in ys.iter_mut().zip(inputs) {
        let at = y.as_mut_ptr().expose_provenance();
        let out = operand(at, cells, &[m, n], &[across, 1]);
        let a = operand(x, encoding, &[m, k], &[down, 1]);
        let strides = [[1, down], [across, 1]][usize::from(lined)];
        let b = operand(w, encoding, &[k, n], &strides);
        assert_eq!(__gemm(out, a, b, Some(bias), alpha), status::DONE);
    }
    ys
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
    let from = operand(at, code::BF16, &[2, 1, 2, 3], &[6, 0, 3, 1]);
    let out = joined.as_mut_ptr().expose_provenance();
    let to = operand(out, code::BF16, &[2, 2, 2, 3], &[12, 6, 3, 1]);
    assert_eq!(__copy(to, from), status::DONE);
    let groups = [&held[..6], &held[..6], &held[6..], &held[6..]];
    assert_eq!(joined.as_slice(), groups.concat());
    let x = [1.0_f32, 2.0, 3.0, 4.0, 5.0, 6.0].map(brain);
    let at = x.as_ptr().expose_provenance();
    let mut y = [0_u16; 12];
    let from = operand(at, code::BF16, &[2, 1, 3], &[3, 0, 1]);
    let out = y.as_mut_ptr().expose_provenance();
    let to = operand(out, code::BF16, &[2, 2, 3], &[6, 3, 1]);
    assert_eq!(__copy(to, from), status::DONE);
    let expected = [
        1.0_f32, 2.0, 3.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 4.0, 5.0, 6.0,
    ];
    assert_eq!(y, expected.map(brain));
    let mut z = [0.0_f32; 6];
    let from = operand(at, code::BF16, &[3, 2], &[1, 3]);
    let out = z.as_mut_ptr().expose_provenance();
    let to = operand(out, code::F32, &[3, 2], &[2, 1]);
    assert_eq!(__copy(to, from), status::DONE);
    assert_eq!(z, [1.0, 4.0, 2.0, 5.0, 3.0, 6.0]);
    let mut turned = [0_u16; 6];
    let from = operand(at, code::BF16, &[3, 2], &[1, 3]);
    let out = turned.as_mut_ptr().expose_provenance();
    let to = operand(out, code::BF16, &[3, 2], &[2, 1]);
    assert_eq!(__copy(to, from), status::DONE);
    assert_eq!(turned, [1.0_f32, 4.0, 2.0, 5.0, 3.0, 6.0].map(brain));
    let mut narrowed = [0_u16; 6];
    let at = z.as_ptr().expose_provenance();
    let from = operand(at, code::F32, &[3, 2], &[2, 1]);
    let out = narrowed.as_mut_ptr().expose_provenance();
    let to = operand(out, code::BF16, &[3, 2], &[2, 1]);
    assert_eq!(__copy(to, from), status::DONE);
    assert_eq!(narrowed, turned);
}

/// The sum, the difference, the product and the quotient of BF16 rows with
/// a binary32 row broadcast over them and with a constant, on the row road
/// (rows of `y` one after the other) and on the element road (a column
/// stride of two), into BF16: both answer the same bits.
#[test]
fn test_zip() {
    let (rows, width) = (3_usize, 37_usize);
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
    for op in [binary::ADD, binary::SUB, binary::MUL, binary::DIV] {
        for right in [true, false] {
            let mut ys =
                [vec![0_u16; rows * width], vec![0_u16; 2 * rows * width]];
            for (y, stride) in ys.iter_mut().zip([1_isize, 2]) {
                let out = y.as_mut_ptr().expose_provenance();
                let to = operand(
                    out,
                    code::BF16,
                    &[rows, width],
                    &[stride * 37, stride],
                );
                let x = operand(a_at, code::BF16, &[rows, width], &[37, 1]);
                let w = right.then(|| operand(b_at, code::F32, &[width], &[1]));
                assert_eq!(__zip(to, x, w, op, 0.75, 1.5), status::DONE);
            }
            let spread: Vec<u16> = ys[1].iter().step_by(2).copied().collect();
            assert_eq!(ys[0], spread);
        }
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
    let to = operand(out, code::F32, &[rows, width], &[29, 1]);
    let from = operand(at, code::BF16, &[rows, width], &[29, 1]);
    assert_eq!(__softmax(to, from, 1, false), status::DONE);
    let out = walked.as_mut_ptr().expose_provenance();
    let to = operand(out, code::F32, &[width, rows], &[3, 1]);
    let from = operand(at, code::BF16, &[width, rows], &[1, 29]);
    assert_eq!(__softmax(to, from, 0, false), status::DONE);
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
        let x = operand(at, code::BF16, &[3, 2, 2], &[4, 2, 1]);
        let at = b.as_ptr().expose_provenance();
        let w = operand(at, code::BF16, &[3, 2, 14], &[28, 14, 1]);
        let out = y.as_mut_ptr().expose_provenance();
        let to = operand(out, code::BF16, &[3, 2, 14], &[28, 14, 1]);
        let at = zeros.as_ptr().expose_provenance();
        let added =
            bias.then(|| operand(at, code::BF16, &[1, 1, 14], &[0, 0, 1]));
        assert_eq!(__gemm(to, x, w, added, 1.0), status::DONE);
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
        let answers = __exp(lanes);
        let expected = lanes.map(|lane| ::polyasm_plugin_math::__exp_f32(lane));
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
        let from = operand(at, code::F32, &[16], &[1]);
        let out = copied.as_mut_ptr().expose_provenance();
        let to = operand(out, code::BF16, &[16], &[2]);
        assert_eq!(__copy(to, from), status::DONE);
        let expected: [u16; 16] = ::core::array::from_fn(|j| copied[2 * j]);
        assert_eq!(__narrow(*lanes), expected);
    }
}
