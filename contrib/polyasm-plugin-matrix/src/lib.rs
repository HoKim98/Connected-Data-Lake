//! The matrix extension instruction set of PolyASM: the dot product, `axpy`,
//! the product of two matrices and the sum over `i32`, `i64`, `f32` and `f64`
//! elements.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions, is its fallback:
//! a machine spells each function it accelerates with an engine of its own and
//! every other one through that body. Integer elements wrap as the integer
//! instructions of WebAssembly do. A machine that accelerates this set spells
//! an engine for every [`Name`].
//!
//! An RNGD card spells the binary32 and 32-bit integer functions of this
//! set: `gemm_f32` on the DPE, the TUC Start command (opcode 16) of the
//! Register File Load form (unit mask 577) loading the panels of `b` into the
//! TRF of each slice and the Start of the Product form (unit mask 39)
//! streaming the rows of `a` through the MAC rows, which sum in binary32 and
//! commit F32 packets of eight channels; `sum`, `dot` and `axpy` on the
//! vector unit, one Start of the Vector form (unit mask 43): `sum` the
//! reduce unit with FloatAdd (3) or IntAdd (0), `dot` the FMA MulF (3) or the
//! FXP Mul (8) ahead of that reduce, and `axpy` the Mul0 unit (13) with
//! `alpha` in its scalar word ahead of the FMA AddF (1) or the FXP Mul and
//! Add (8, 6) over a pair of runs; DMA_W commands (opcode 22) carry the
//! operands in and the result out and the Wait command (opcode 17) on each
//! Start closes it. Expected: the integer functions bits equal to this body,
//! and the binary32 sums equal within the rounding of the summation order of
//! the card. The 64-bit elements keep this body on the host.

#![feature(macro_metavar_expr_concat)]
#![no_std]

pub mod consts;

use ::core::{array, hint, mem::MaybeUninit, ptr, slice, str::FromStr};
use ::polyasm_plugin_memory as memory;
use ::polyasm_plugin_vector as vector;

/// The extents of one product `c = a · b`: `a` spans `rows` by `depth`
/// elements, `b` spans `depth` by `columns` elements and `c` spans `rows` by
/// `columns` elements, and `strides` holds the count of elements from the
/// start of one row to the start of the next in `a`, `b` and `c`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    pub rows: usize,
    pub columns: usize,
    pub depth: usize,
    pub strides: [usize; 3],
}

/// Declares the functions of this set over each element type, with the sum
/// and the product of the type and the sum and the product of its vectors of
/// the vector set, and the partial load and store of its vectors: the
/// variants of [`Name`] and the `extern "polyasm" fn` of each.
macro_rules! matrix {
    ($(
        $ty:ident $Ty:ident: $add:path, $mul:path;
        $lanes:literal $vadd:ident $vmul:ident $fuse:expr;
        $few:literal $sadd:ident $smul:ident;
        $part:expr, $put:expr;
    )+) => {
        /// One function of this set.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Name {
            $(
                ${concat(Dot, $Ty)},
                ${concat(Axpy, $Ty)},
                ${concat(Gemm, $Ty)},
                ${concat(Sum, $Ty)},
            )+
        }

        /// Answers the function of each name.
        impl FromStr for Name {
            type Err = ();

            fn from_str(name: &str) -> Result<Self, ()> {
                match name {
                    $(
                        concat!("dot_", stringify!($ty)) => {
                            Ok(Self::${concat(Dot, $Ty)})
                        }
                        concat!("axpy_", stringify!($ty)) => {
                            Ok(Self::${concat(Axpy, $Ty)})
                        }
                        concat!("gemm_", stringify!($ty)) => {
                            Ok(Self::${concat(Gemm, $Ty)})
                        }
                        concat!("sum_", stringify!($ty)) => {
                            Ok(Self::${concat(Sum, $Ty)})
                        }
                    )+
                    _ => Err(()),
                }
            }
        }

        $(
            /// Answers the sum of the products of each pair of elements of
            /// `a` and `b`.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(matrix, ${concat(dot_, $ty)})]
            pub extern "polyasm" fn ${concat(__dot_, $ty)}(
                a: &[$ty],
                b: &[$ty],
            ) -> $ty {
                self::total::<$ty, $lanes, { consts::BLOCK / ($lanes * ::core::mem::size_of::<$ty>()) }, { (if ::core::mem::size_of::<$ty>() == 8 { 4 } else { 2 }) * consts::BLOCK / ($lanes * ::core::mem::size_of::<$ty>()) }, $few>(
                    (a, b),
                    consts::DOTTED,
                    ($add, |x, y| vector::$vadd(x, y), |x, y| vector::$sadd(x, y)),
                    (
                        |acc, x, y| $add(acc, $mul(x, y)),
                        $fuse,
                        |acc, x, y| vector::$sadd(acc, vector::$smul(x, y)),
                    ),
                )
            }

            /// Adds `alpha` times each element of `x` into the element of `y`
            /// at its place.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(matrix, ${concat(axpy_, $ty)})]
            pub extern "polyasm" fn ${concat(__axpy_, $ty)}(
                alpha: $ty,
                x: &[$ty],
                y: &mut [$ty],
            ) {
                for (y, &x) in y.iter_mut().zip(x) {
                    *y = $add(*y, $mul(alpha, x));
                }
            }

            /// Writes the product `a · b` of the extents `shape` into `c`.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(matrix, ${concat(gemm_, $ty)})]
            pub extern "polyasm" fn ${concat(__gemm_, $ty)}(
                shape: Shape,
                a: &[$ty],
                b: &[$ty],
                c: &mut [$ty],
            ) {
                self::product::<$ty, $lanes, { consts::ROWS }, $few>(
                    shape,
                    (a, b, c),
                    $fuse,
                    ($part, $put),
                    (
                        |x, y| ${concat(__dot_, $ty)}(x, y),
                        $add,
                        |x, y| vector::$vadd(x, y),
                    ),
                );
            }

            /// Answers the sum of the elements of `a`.
            #[cfg(not(bootstrap))]
            #[::core::polyasm::extension(matrix, ${concat(sum_, $ty)})]
            pub extern "polyasm" fn ${concat(__sum_, $ty)}(a: &[$ty]) -> $ty {
                self::total::<$ty, $lanes, { consts::BLOCK / ($lanes * ::core::mem::size_of::<$ty>()) }, { 2 * consts::BLOCK / ($lanes * ::core::mem::size_of::<$ty>()) }, $few>(
                    (a, a),
                    consts::SUMMED,
                    ($add, |x, y| vector::$vadd(x, y), |x, y| vector::$sadd(x, y)),
                    (
                        |acc, x, _| $add(acc, x),
                        |acc, x, _| vector::$vadd(acc, x),
                        |acc, x, _| vector::$sadd(acc, x),
                    ),
                )
            }
        )+
    };
}

matrix! {
    i32 I32: i32::wrapping_add, i32::wrapping_mul;
    16 __i32x16_add __i32x16_mul |acc, x, y| vector::__i32x16_add(acc, vector::__i32x16_mul(x, y));
    4 __i32x4_add __i32x4_mul;
    |from| vector::__i32x16_load_partial(from),
    |to, a| vector::__i32x16_store_partial(to, a);
    i64 I64: i64::wrapping_add, i64::wrapping_mul;
    8 __i64x8_add __i64x8_mul |acc, x, y| vector::__i64x8_add(acc, vector::__i64x8_mul(x, y));
    2 __i64x2_add __i64x2_mul;
    |from| vector::__i64x8_load_partial(from),
    |to, a| vector::__i64x8_store_partial(to, a);
    f32 F32: ::core::ops::Add::add, ::core::ops::Mul::mul;
    16 __f32x16_add __f32x16_mul |acc, x, y| vector::__f32x16_fma(x, y, acc);
    4 __f32x4_add __f32x4_mul;
    |from| vector::__f32x16_load_partial(from),
    |to, a| vector::__f32x16_store_partial(to, a);
    f64 F64: ::core::ops::Add::add, ::core::ops::Mul::mul;
    8 __f64x8_add __f64x8_mul |acc, x, y| vector::__f64x8_fma(x, y, acc);
    2 __f64x2_add __f64x2_mul;
    |from| vector::__f64x8_load_partial(from),
    |to, a| vector::__f64x8_store_partial(to, a);
}

/// Answers the sum over the pairs of elements of `a` and `b` at one place of
/// `each` of the pair: fewer than `S` elements, and fewer than `L` elements
/// of a type of two lanes or fewer, one by one in order, so a loop of a
/// caller holds few branches on the count; up to `L` elements of a wider
/// type in vectors of `S` lanes through `few`, the `S` lanes in halves and
/// the elements past them one by one; every other slice through
/// [`self::wide`], fetching ahead as `fetch` names.
#[inline(always)]
fn total<
    T: Copy + Default,
    const L: usize,
    const V: usize,
    const W: usize,
    const S: usize,
>(
    (a, b): (&[T], &[T]),
    fetch: (usize, usize, usize),
    (add, sum, _): (
        impl Fn(T, T) -> T,
        impl Fn([T; L], [T; L]) -> [T; L],
        impl Fn([T; S], [T; S]) -> [T; S],
    ),
    (each, step, few): (
        impl Fn(T, T, T) -> T,
        impl Fn([T; L], [T; L], [T; L]) -> [T; L],
        impl Fn([T; S], [T; S], [T; S]) -> [T; S],
    ),
) -> T {
    let count = a.len().min(b.len());
    let (a, b) = (&a[..count], &b[..count]);
    let one = |acc, (&x, &y): (&T, &T)| each(acc, x, y);
    if count < S || (S <= 2 && count < L) {
        return a.iter().zip(b).fold(T::default(), one);
    }
    if S > 2 && count <= L {
        let mut low = [T::default(); S];
        let ((sa, ra), (sb, rb)) = (a.as_chunks::<S>(), b.as_chunks::<S>());
        for (&x, &y) in sa.iter().zip(sb) {
            low = few(low, x, y);
        }
        let mut half = S / 2;
        while half > 0 {
            for k in 0..half {
                low[k] = add(low[k], low[k + half]);
            }
            half /= 2;
        }
        return ra.iter().zip(rb).fold(low[0], one);
    }
    self::wide::<T, L, V, W, S>(a, b, fetch, (add, sum), (each, step, few))
}

/// Answers the sum of [`self::total`] over slices of `S` elements or more of
/// one count, in a function of its own, so each caller holds the shorter
/// path alone: fewer than twice `L` elements of a type of two lanes or fewer
/// as one vector of `L` lanes through `step`, the `L` lanes in halves and the
/// elements past them one by one; fewer than [`consts::CHAINS`] times `V`
/// vectors and one more of a wider type through `step` in two chains, a
/// pair of vectors a step, the lanes in halves down to `S` lanes, the elements
/// past the last vector in vectors of `S` lanes through `few`, the `S` lanes in
/// halves and the elements past them one by one; else the elements before
/// the first vector
/// of `a` on its bound, for
/// slices of the first bytes of [`consts::FAR`] or more whose slices together
/// lie outside its ranges, and the first half vector of a slice on that bound
/// whose slices together lie inside one, so its runs read across lines, in
/// vectors of `S` lanes through `few` and the elements past them one by one;
/// for slices of the bytes of `fetch` it fetches up to or more, or of
/// [`consts::WIDE`] bytes of both slices of a dot product together, the runs
/// of [`self::runs`] in [`consts::CHAINS`] chains of `W` vectors each with
/// zero fetch, each chain then folded into a chain of `V` vectors; then the
/// runs of [`self::runs`] in [`consts::CHAINS`] chains of `V` vectors each,
/// which fetch the first line of each run they read below
/// [`consts::DISTANT`] bytes of all the slices together or over
/// [`consts::RESIDENT`] bytes of a slice, which read with zero fetch over
/// [`consts::SOLE`] bytes of the one slice of a sum, and which fetch each
/// line of the next run the distance of `fetch` ahead from there on; then the
/// vectors
/// past the last run each in its place of the chains, then the vectors of
/// each chain and the two chains through `sum` and the lanes in halves down
/// to `S` lanes, beside them the vectors of `S` lanes past the last vector of
/// `L` lanes through `few`, then both together and the `S` lanes in halves,
/// and the elements past the last of them one by one beside them.
#[inline(never)]
fn wide<
    T: Copy + Default,
    const L: usize,
    const V: usize,
    const W: usize,
    const S: usize,
>(
    a: &[T],
    b: &[T],
    (ahead, fetched, slices): (usize, usize, usize),
    (add, sum): (impl Fn(T, T) -> T, impl Fn([T; L], [T; L]) -> [T; L]),
    (each, step, few): (
        impl Fn(T, T, T) -> T,
        impl Fn([T; L], [T; L], [T; L]) -> [T; L],
        impl Fn([T; S], [T; S], [T; S]) -> [T; S],
    ),
) -> T {
    let (count, b) = (a.len(), &b[..a.len()]);
    let one = |acc, (&x, &y): (&T, &T)| each(acc, x, y);
    if S <= 2 && count < 2 * L {
        let ((va, ra), (vb, rb)) = (a.as_chunks::<L>(), b.as_chunks::<L>());
        let mut lanes = step([T::default(); L], va[0], vb[0]);
        let mut half = L / 2;
        while half > 0 {
            for k in 0..half {
                lanes[k] = add(lanes[k], lanes[k + half]);
            }
            half /= 2;
        }
        return ra.iter().zip(rb).fold(lanes[0], one);
    }
    if S > 2 && count < (consts::CHAINS * V + 1) * L {
        let ((va, ra), (vb, rb)) = (a.as_chunks::<L>(), b.as_chunks::<L>());
        let ((pa, la), (pb, lb)) = (va.as_chunks::<2>(), vb.as_chunks::<2>());
        let mut chains = [[T::default(); L]; 2];
        for (&[x, z], &[y, w]) in pa.iter().zip(pb) {
            chains = [step(chains[0], x, y), step(chains[1], z, w)];
        }
        if let (Some(&x), Some(&y)) = (la.first(), lb.first()) {
            chains[0] = step(chains[0], x, y);
        }
        let mut lanes = sum(chains[0], chains[1]);
        let mut half = L / 2;
        while half >= S {
            for k in 0..half {
                lanes[k] = add(lanes[k], lanes[k + half]);
            }
            half /= 2;
        }
        let ((sa, rest), sb) = (ra.as_chunks::<S>(), rb.as_chunks::<S>().0);
        let mut low: [T; S] = array::from_fn(|k| lanes[k]);
        for (&x, &y) in sa.iter().zip(sb) {
            low = few(low, x, y);
        }
        let mut half = S / 2;
        while half > 0 {
            for k in 0..half {
                low[k] = add(low[k], low[k + half]);
            }
            half /= 2;
        }
        let tail = rest.iter().zip(&rb[ra.len() - rest.len()..]);
        return tail.fold(low[0], one);
    }
    let lead = a.as_ptr().align_offset(size_of::<[T; L]>());
    let (bytes, (near, across)) = (count * size_of::<T>(), consts::FAR);
    let crossed = across.iter().any(|it| it.contains(&(bytes * slices)));
    let lead = match (lead, crossed) {
        (0, true) => L / 2,
        (lead, false) if lead < L && bytes >= near => lead,
        _ => 0,
    };
    let (fa, fr) = a[..lead].as_chunks::<S>();
    let mut front = [T::default(); S];
    for (&x, &y) in fa.iter().zip(b[..lead].as_chunks::<S>().0) {
        front = few(front, x, y);
    }
    let first = fr
        .iter()
        .zip(&b[lead - fr.len()..lead])
        .fold(T::default(), one);
    let (a, b) = (&a[lead..], &b[lead..]);
    let (va, ta) = a.as_chunks::<L>();
    let (vb, tb) = b.as_chunks::<L>();
    let mut chains = [[[T::default(); L]; V]; consts::CHAINS];
    let pair = consts::CHAINS * V;
    let (mut pa, ra) = va.split_at(va.len() / pair * pair);
    let (mut pb, rb) = vb.split_at(vb.len() / pair * pair);
    let ahead = (ahead, slices);
    let paired = slices == 2 && consts::WIDE.contains(&(bytes * slices));
    if bytes >= fetched || paired {
        let pairs = consts::CHAINS * W;
        let (wa, rest) = pa.split_at(pa.len() / pairs * pairs);
        let (wb, more) = pb.split_at(pb.len() / pairs * pairs);
        let wide = [[[T::default(); L]; W]; consts::CHAINS];
        let wide =
            self::runs::<T, L, W, false, false>((wa, wb), wide, ahead, &step);
        for (chain, wide) in chains.iter_mut().zip(wide) {
            for (k, acc) in chain.iter_mut().enumerate() {
                let rest = (k + V..W).step_by(V);
                *acc = rest.fold(wide[k], |s, j| sum(s, wide[j]));
            }
        }
        (pa, pb) = (rest, more);
    }
    let resident = consts::RESIDENT.contains(&bytes);
    let sole = slices == 1 && consts::SOLE.contains(&bytes);
    chains = match (bytes * slices < consts::DISTANT || resident, sole) {
        (_, true) => {
            self::runs::<T, L, V, false, false>((pa, pb), chains, ahead, &step)
        }
        (true, false) => {
            self::runs::<T, L, V, true, true>((pa, pb), chains, ahead, &step)
        }
        (false, false) => {
            self::runs::<T, L, V, true, false>((pa, pb), chains, ahead, &step)
        }
    };
    for k in 0..pair {
        if let (Some(&x), Some(&y)) = (ra.get(k), rb.get(k)) {
            let acc = &mut chains[k / V][k % V];
            *acc = step(*acc, x, y);
        }
    }
    let fold = |it: [[T; L]; V]| it[1..].iter().fold(it[0], |s, &v| sum(s, v));
    let [top, bottom] = chains.map(fold);
    let mut lanes = sum(top, bottom);
    let mut half = L / 2;
    while half >= S {
        for k in 0..half {
            lanes[k] = add(lanes[k], lanes[k + half]);
        }
        half /= 2;
    }
    let (sa, rest) = ta.as_chunks::<S>();
    for (&x, &y) in sa.iter().zip(tb.as_chunks::<S>().0) {
        front = few(front, x, y);
    }
    let mut low: [T; S] = array::from_fn(|k| add(lanes[k], front[k]));
    let mut half = S / 2;
    while half > 0 {
        for k in 0..half {
            low[k] = add(low[k], low[k + half]);
        }
        half /= 2;
    }
    let tail = rest.iter().zip(&tb[ta.len() - rest.len()..]);
    add(low[0], tail.fold(first, one))
}

/// Answers `chains` with each run of `xs` and `ys` of [`consts::CHAINS`]
/// times `V` vectors added through `step`, every other run in the next chain,
/// the chains in two halves of their own loops, so each loop unrolls whole,
/// each run where `FETCH` holds then fetching each line of the next run of
/// the first `slices` of the two the bytes `ahead` past it, or, where `NEAR`
/// holds too, the first line of the run it read, so the misses of its loads
/// alone fill its lines; the branch at the end of the loop stands ahead of the
/// fetch, so the loop runs one run a step.
#[inline(always)]
fn runs<
    T: Copy,
    const L: usize,
    const V: usize,
    const FETCH: bool,
    const NEAR: bool,
>(
    (mut xs, mut ys): (&[[T; L]], &[[T; L]]),
    mut chains: [[[T; L]; V]; consts::CHAINS],
    (ahead, slices): (usize, usize),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
) -> [[[T; L]; V]; consts::CHAINS] {
    let pair = consts::CHAINS * V;
    while xs.len() >= pair {
        // SAFETY: `xs` and `ys` hold the same count of vectors, a multiple of
        // `pair`, so each holds `pair` vectors past every run.
        let [(x, rx), (y, ry)] = unsafe {
            [xs.split_at_unchecked(pair), ys.split_at_unchecked(pair)]
        };
        let mut runs = x.as_chunks::<V>().0.iter().zip(y.as_chunks::<V>().0);
        let (top, bottom) = chains.split_at_mut(consts::CHAINS / 2);
        for (chain, (xs, ys)) in top.iter_mut().zip(&mut runs) {
            for ((acc, &x), &y) in chain.iter_mut().zip(xs).zip(ys) {
                *acc = step(*acc, x, y);
            }
        }
        for (chain, (xs, ys)) in bottom.iter_mut().zip(runs) {
            for ((acc, &x), &y) in chain.iter_mut().zip(xs).zip(ys) {
                *acc = step(*acc, x, y);
            }
        }
        (xs, ys) = (rx, ry);
        if FETCH && NEAR && xs.len() >= pair {
            memory::__fetch(x.as_ptr().cast::<u8>());
        } else if FETCH && xs.len() >= pair {
            for line in (0..size_of_val(x)).step_by(consts::LINE) {
                for slice in [xs, ys].iter().take(slices) {
                    let at = slice.as_ptr().cast::<u8>();
                    memory::__fetch(at.wrapping_add(ahead + line));
                }
            }
        }
    }
    chains
}

/// Writes the product `a · b` of the extents `shape` into `c`, each cell the
/// sum of its products over the rows of `b` in order through `step`: zero in
/// every cell for a depth of zero; for one column of `b` and a depth of one
/// of a type of two lanes or fewer one product of one lane through `part` and
/// `step` a cell; for one column of `b` on consecutive
/// elements through [`self::columned`]; for two, four or eight
/// columns below `L`, on consecutive
/// rows of `b` through [`self::narrows`], the vectors of its rows adding
/// through `merge`; for fewer columns than one vector through
/// [`self::narrowed`]; for one row of `a` through [`self::line`] or
/// [`self::single`]; else through [`self::wider`]. A product whose extents
/// reach past its matrices traps before it writes a cell.
#[inline(always)]
fn product<
    T: Copy + Default,
    const L: usize,
    const R: usize,
    const S: usize,
>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (part, put): (impl Fn(&[T]) -> [T; L], impl Fn(&mut [T], [T; L])),
    (dot, add, merge): (
        impl Fn(&[T], &[T]) -> T,
        impl Fn(T, T) -> T,
        impl Fn([T; L], [T; L]) -> [T; L],
    ),
) {
    let Shape {
        rows,
        columns,
        depth,
        strides: [at, down, to],
    } = shape;
    if rows == 0 || columns == 0 {
        return;
    }
    let end = |count: usize, stride: usize, extent: usize| {
        let last = (count - 1).checked_mul(stride);
        last.and_then(|it| it.checked_add(extent)).unwrap()
    };
    let c = &mut c[..end(rows, to, columns)];
    if depth == 0 {
        for row in 0..rows {
            c[row * to..][..columns].fill(T::default());
        }
        return;
    }
    let (a, b) = (&a[..end(rows, at, depth)], &b[..end(depth, down, columns)]);
    if S <= 2 && columns == 1 && depth == 1 {
        let ys = part(b);
        for row in 0..rows {
            let xs = part(&a[row * at..][..1]);
            c[row * to] = step([T::default(); L], xs, ys)[0];
        }
        return;
    }
    if columns == 1 && down == 1 {
        let sums = (&dot, (&add, &part, &merge));
        return self::columned::<T, L, S>(shape, (a, b, c), &step, sums);
    }
    let (at, sums) = ((a, b, &mut *c), (&add, &part, &merge));
    match (columns, down == columns) {
        (2, true) if 2 < L => {
            return self::narrows::<T, L, 2>(shape, at, &step, sums);
        }
        (4, true) if 4 < L => {
            return self::narrows::<T, L, 4>(shape, at, &step, sums);
        }
        (8, true) if 8 < L => {
            return self::narrows::<T, L, 8>(shape, at, &step, sums);
        }
        _ => {}
    }
    let parts = (&part, &put);
    if columns < L {
        return self::narrowed::<T, L, R>(shape, (a, b, c), &step, parts);
    }
    if rows == 1 {
        let at = (a, b, c);
        let (lined, dense) = consts::LINED;
        let dense = down == columns && columns >= dense * L;
        match columns >= lined * L || dense {
            true if size_of_val(b) >= consts::RESIDENT.start => {
                self::line::<T, L, true>(shape, at, &step, parts)
            }
            true => self::line::<T, L, false>(shape, at, &step, parts),
            false => self::single::<T, L>(shape, at, &step, (&add, parts)),
        }
        return;
    }
    let sums = (&dot, sums);
    self::wider::<T, L, R, S>(shape, (a, b, c), &step, sums, parts);
}

/// Writes the product `a · b` of the extents `shape` of one column of `b` on
/// consecutive elements: for four rows or more of `a` of two, four or eight
/// elements one after the other through [`self::shorts`], for fewer
/// consecutive elements than one vector else through [`self::short`], else,
/// over a depth of two vectors or more or a type of two lanes or fewer, the
/// rows in blocks of four through [`self::columns`], then one dot product
/// through `dot` a row, in a function of its own, so the entry of
/// [`self::product`] stays short.
#[inline(never)]
fn columned<T: Copy + Default, const L: usize, const S: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (dot, (add, part, merge)): (
        &impl Fn(&[T], &[T]) -> T,
        (
            &impl Fn(T, T) -> T,
            &impl Fn(&[T]) -> [T; L],
            &impl Fn([T; L], [T; L]) -> [T; L],
        ),
    ),
) {
    let Shape {
        rows,
        depth,
        strides: [at, _, to],
        ..
    } = shape;
    if rows >= 4 {
        let (slices, sums) = ((a, b, &mut *c), (add, part));
        match (depth, at == depth) {
            (2, true) => {
                return self::shorts::<T, L, 2>(shape, slices, step, sums);
            }
            (4, true) => {
                return self::shorts::<T, L, 4>(shape, slices, step, sums);
            }
            (8, true) => {
                return self::shorts::<T, L, 8>(shape, slices, step, sums);
            }
            _ => {}
        }
    }
    if depth < L {
        return self::short::<T, L>(shape, (a, b, c), step, (add, part));
    }
    let blocks = match depth >= 2 * L || S <= 2 {
        true => rows / 4 * 4,
        false => 0,
    };
    if blocks > 0 {
        let slices = (a, b, &mut *c);
        self::columns::<T, L>(shape, slices, step, (part, merge));
    }
    for row in blocks..rows {
        c[row * to] = dot(&a[row * at..][..depth], b);
    }
}

/// Writes the product `a · b` of the extents `shape` of `L` columns or more
/// over two rows or more of `a` through [`self::band`]: for `b` off the bound
/// of a vector of a type of eight lanes or fewer, its rows a whole count of
/// vectors apart and [`consts::BOUNDED`] vectors wide or more, the columns
/// before the bound through the parts of `parts`, then the columns from the
/// bound on as a product of their own, so every vector of `b` reads on its
/// bound; where a run of four vectors of `b` spans [`consts::QUADS`] bytes at
/// most, over rows that leave a block of `R` rows part filled, over two blocks
/// of `R` rows at most or a depth of [`consts::SHALLOW`] rows at most, in
/// blocks of four rows the columns in runs of four vectors of `L`
/// lanes, then in blocks of `R` rows in runs of two vectors, then of one
/// vector, through [`self::tall`] for a type of eight lanes over a depth past
/// [`consts::SHALLOW`] rows and a whole count of blocks of twice
/// [`consts::ROWS`] rows, then the columns past the last vector through
/// [`self::last`], in a function of its own, so the entry of [`self::product`]
/// stays short.
#[inline(never)]
fn wider<T: Copy + Default, const L: usize, const R: usize, const S: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sums: (
        &impl Fn(&[T], &[T]) -> T,
        (
            &impl Fn(T, T) -> T,
            &impl Fn(&[T]) -> [T; L],
            &impl Fn([T; L], [T; L]) -> [T; L],
        ),
    ),
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let Shape {
        rows,
        columns,
        depth,
        ..
    } = shape;
    if L <= 8 && columns >= consts::BOUNDED * L {
        let lead = b.as_ptr().align_offset(size_of::<[T; L]>());
        let whole = shape.strides[1].is_multiple_of(L);
        if lead > 0 && whole {
            let edge = Shape {
                columns: lead,
                ..shape
            };
            let at = (a, b, &mut *c);
            self::band::<T, L, R, 1, true>(edge, (0, lead), at, step, parts);
            let rest = Shape {
                columns: columns - lead,
                ..shape
            };
            let at = (a, &b[lead..], &mut c[lead..]);
            return self::wider::<T, L, R, S>(rest, at, step, sums, parts);
        }
    }
    let (pairs, whole) = (columns / (2 * L) * (2 * L), columns / L * L);
    let bytes = depth * 2 * L * size_of::<T>();
    let packs = R >= 8 && rows >= 4 * R && depth <= consts::DEEP;
    let packs = packs && bytes >= consts::PACKED;
    let fits = depth * 4 * L * size_of::<T>() <= consts::QUADS;
    let strip =
        fits && (rows % R != 0 || depth <= consts::SHALLOW || rows <= 2 * R);
    let quads = usize::from(strip) * (columns / (4 * L) * (4 * L));
    for column in (0..quads).step_by(4 * L) {
        let run = (column, L);
        self::band::<T, L, 4, 4, false>(
            shape,
            run,
            (a, b, &mut *c),
            step,
            parts,
        );
    }
    for column in (quads..pairs).step_by(2 * L) {
        if packs && !strip {
            let at = (a, b, &mut *c);
            self::packed::<T, L, R>(shape, column, at, step, parts);
            continue;
        }
        let run = (column, L);
        self::band::<T, L, R, 2, false>(
            shape,
            run,
            (a, b, &mut *c),
            step,
            parts,
        );
    }
    let deep = rows.is_multiple_of(2 * consts::ROWS) && depth > consts::SHALLOW;
    if whole > pairs && L == 8 && deep {
        self::tall::<T, L>(shape, pairs, (a, b, &mut *c), step, parts);
    } else if whole > pairs {
        let run = (pairs, L);
        self::band::<T, L, R, 1, false>(
            shape,
            run,
            (a, b, &mut *c),
            step,
            parts,
        );
    }
    if columns > whole {
        self::last::<T, L, R, S>(shape, whole, (a, b, c), step, sums, parts);
    }
}

/// Writes the run of `c` of one vector from `column` of the product `a · b`
/// of the extents `shape` through [`self::band`] in blocks of twice
/// [`consts::ROWS`] rows, in a function of its own, so the entry of
/// [`self::wider`] stays short.
#[inline(never)]
fn tall<T: Copy + Default, const L: usize>(
    shape: Shape,
    column: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let run = (column, L);
    let at = (a, b, c);
    self::band::<T, L, { 2 * consts::ROWS }, 1, false>(
        shape, run, at, step, parts,
    );
}

/// Writes the product `a · b` of the extents `shape` of fewer columns than
/// one vector through [`self::band`] and the parts of `parts`, in a function
/// of its own, so the entry of [`self::product`] stays short.
#[inline(never)]
fn narrowed<T: Copy + Default, const L: usize, const R: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let run = (0, shape.columns);
    self::band::<T, L, R, 1, true>(shape, run, (a, b, c), step, parts);
}

/// Writes the columns of `c` from `whole` on, past the last vector, of the
/// product `a · b` of the extents `shape`: one, two, four or eight of them
/// over four rows or more and a depth of [`consts::DEEP`] at most through
/// [`self::tails`], else through [`self::band`] and the parts of `parts`, in
/// a function of its own, so the entry of [`self::product`] stays short.
#[inline(never)]
fn last<T: Copy + Default, const L: usize, const R: usize, const S: usize>(
    shape: Shape,
    whole: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sums: (
        &impl Fn(&[T], &[T]) -> T,
        (
            &impl Fn(T, T) -> T,
            &impl Fn(&[T]) -> [T; L],
            &impl Fn([T; L], [T; L]) -> [T; L],
        ),
    ),
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let Shape {
        rows,
        columns,
        depth,
        ..
    } = shape;
    let (fits, at) = (rows >= 4 && depth <= consts::DEEP, (a, b, &mut *c));
    match (columns - whole, fits) {
        (1, true) if depth >= 2 * L || S <= 2 => {
            return self::tails::<T, L, 1>(shape, whole, at, step, sums);
        }
        (2, true) if L <= 8 => {
            return self::tails::<T, L, 2>(shape, whole, at, step, sums);
        }
        (4, true) if 4 < L => {
            return self::tails::<T, L, 4>(shape, whole, at, step, sums);
        }
        (8, true) if 8 < L => {
            return self::tails::<T, L, 8>(shape, whole, at, step, sums);
        }
        _ => {}
    }
    let run = (whole, columns - whole);
    self::band::<T, L, R, 1, true>(shape, run, (a, b, c), step, parts);
}

/// Writes the `C` columns of `c` from `whole` on of the product `a · b` of
/// the extents `shape` over one panel of those `C` elements of each row of
/// `b`, [`consts::DEEP`] rows at most, copied one row after the other: the
/// one column through [`self::columns`] and the rows past its last block of
/// four through `dot`, two or more through [`self::narrows`], so the vectors
/// of the columns hold the cells of several rows of `c`, in a function of its
/// own, so its loops hold the registers alone.
#[inline(never)]
fn tails<T: Copy + Default, const L: usize, const C: usize>(
    shape: Shape,
    whole: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (dot, (add, part, merge)): (
        &impl Fn(&[T], &[T]) -> T,
        (
            &impl Fn(T, T) -> T,
            &impl Fn(&[T]) -> [T; L],
            &impl Fn([T; L], [T; L]) -> [T; L],
        ),
    ),
) {
    let Shape {
        rows,
        depth,
        strides: [at, down, to],
        ..
    } = shape;
    let mut panel = MaybeUninit::<[[T; C]; consts::DEEP]>::uninit();
    let lines = panel.as_mut_ptr().cast::<T>();
    for k in 0..depth {
        // SAFETY: the columns from `whole` lie inside the columns of `b` and
        // the row inside its rows, the extents [`self::product`] cuts `b` to,
        // and the row of the panel inside its rows, `depth` passing
        // [`consts::DEEP`] nowhere.
        unsafe {
            let from = b.as_ptr().add(k * down + whole);
            ptr::copy_nonoverlapping(from, lines.add(k * C), C);
        }
    }
    let inner = Shape {
        columns: C,
        strides: [at, C, to],
        ..shape
    };
    // SAFETY: the loop above writes the first `depth` rows of the panel.
    let flat = unsafe { slice::from_raw_parts(lines, depth * C) };
    let c = &mut c[whole..];
    match C {
        1 => {
            let sums = (part, merge);
            self::columns::<T, L>(inner, (a, flat, &mut *c), step, sums);
            for row in rows / 4 * 4..rows {
                c[row * to] = dot(&a[row * at..][..depth], flat);
            }
        }
        _ => {
            let sums = (add, part, merge);
            self::narrows::<T, L, C>(inner, (a, flat, c), step, sums);
        }
    }
}

/// Writes the cells of the run of `c` of two vectors from `column` over
/// every row as [`self::band`] writes them, over one panel of the rows of
/// `b`, [`consts::DEEP`] at most, the two vectors of the run of each row
/// first copied one row after the other, so every block of rows reads the
/// panel in order.
#[inline(never)]
fn packed<T: Copy + Default, const L: usize, const R: usize>(
    shape: Shape,
    column: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let Shape {
        depth,
        strides: [at, down, to],
        ..
    } = shape;
    let mut panel = MaybeUninit::<[[[T; L]; 2]; consts::DEEP]>::uninit();
    let rows = panel.as_mut_ptr().cast::<T>();
    for k in 0..depth {
        // SAFETY: the run lies inside the columns of `b` and the row inside
        // its rows, the extents [`self::product`] cuts `b` to, and the row of
        // the panel inside its rows, `depth` passing [`consts::DEEP`] nowhere.
        unsafe {
            let from = b.as_ptr().add(k * down + column);
            ptr::copy_nonoverlapping(from, rows.add(k * 2 * L), 2 * L);
        }
    }
    let inner = Shape {
        strides: [at, 2 * L, to],
        ..shape
    };
    // SAFETY: the loop above writes the first `depth` rows of the panel.
    let flat = unsafe { slice::from_raw_parts(rows, depth * 2 * L) };
    let at = (a, flat, &mut c[column..]);
    self::band::<T, L, R, 2, false>(inner, (0, L), at, step, parts);
}

/// Writes the one row of `c` where `a` holds one row: for a row of `c` of
/// [`consts::FOURS`] bytes at most and `b` below the first bytes of
/// [`consts::RESIDENT`], for each eight rows of `b` in order the
/// elements of `a` at their places in every lane summed through `step` with
/// the vectors of those rows of `b` into the vectors of `c`, one load and one
/// store of each vector of `c` for the eight, the first eight from zero, else
/// each cell zero first, then each
/// row past the last eight alone, the lanes past the last vector through the
/// parts of `parts`, so each cell sums its rows of `b` in order and `b`
/// reads in the order of its elements, eight rows at a time for the shorter
/// rows, where `FETCH` holds each vector of a row fetching the line
/// [`consts::STREAMED`] bytes past it, in a function of its own, so the entry
/// of [`self::product`] stays short.
#[inline(never)]
fn line<T: Copy + Default, const L: usize, const FETCH: bool>(
    Shape {
        columns,
        depth,
        strides: [_, down, _],
        ..
    }: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (part, put): (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let c = &mut c[..columns];
    let fours = !FETCH && columns * size_of::<T>() <= consts::FOURS;
    let steps = if fours { depth / 8 * 8 } else { 0 };
    if steps == 0 {
        c.fill(T::default());
    }
    for k in (0..steps).step_by(8) {
        let xs: [T; 8] = array::from_fn(|j| a[k + j]);
        // SAFETY: the eight rows from `k` lie inside the depth, the extents
        // [`self::product`] cuts `b` to.
        let row = |j: usize| unsafe { b.as_ptr().add((k + j) * down) };
        let rows: [*const T; 8] = array::from_fn(row);
        let (cs, rest) = c.as_chunks_mut::<L>();
        for (v, acc) in cs.iter_mut().enumerate() {
            let mut sum = if k == 0 { [T::default(); L] } else { *acc };
            for (&x, &row) in xs.iter().zip(&rows) {
                // SAFETY: the vector `v` lies inside the columns of each row.
                let y = unsafe { row.add(v * L).cast::<[T; L]>().read() };
                sum = step(sum, [x; L], y);
            }
            *acc = sum;
        }
        if !rest.is_empty() {
            let mut sum = if k == 0 {
                [T::default(); L]
            } else {
                part(rest)
            };
            for (j, &x) in xs.iter().enumerate() {
                let start = (k + j) * down + cs.len() * L;
                sum = step(sum, [x; L], part(&b[start..][..rest.len()]));
            }
            put(rest, sum);
        }
    }
    for (k, &x) in (steps..).zip(&a[steps..depth]) {
        let (ys, tail) = b[k * down..][..columns].as_chunks::<L>();
        let (cs, rest) = c.as_chunks_mut::<L>();
        for (acc, y) in cs.iter_mut().zip(ys) {
            if FETCH {
                let at = y.as_ptr().cast::<u8>();
                memory::__fetch(at.wrapping_add(consts::STREAMED));
            }
            *acc = step(*acc, [x; L], *y);
        }
        if !rest.is_empty() {
            put(rest, step(part(rest), [x; L], part(tail)));
        }
    }
}

/// Writes the cells of the run of `c` of `N` vectors from the first place of
/// `run` over every row, the lanes of its last vector through the parts of
/// `parts` where `PART` holds, as many as the second place of `run` names:
/// the rows in blocks of `R` rows, then five to seven rows past them, where
/// `R` names eight, as one more block of eight whose rows past the last row
/// read and write the last row, each such cell written again holding the
/// same sum, then of four where `R` passes four, then
/// three rows past a block, where `PART` holds, as one more block of four
/// over the last four rows, each cell written twice holding the same sum,
/// else of two and one, each through [`self::block`].
#[inline(always)]
fn band<
    T: Copy + Default,
    const L: usize,
    const R: usize,
    const N: usize,
    const PART: bool,
>(
    shape: Shape,
    run: (usize, usize),
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    parts: (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let mut row = 0;
    while row + R <= shape.rows {
        let at = (row, run);
        self::block::<T, L, N, R, PART>(
            shape,
            at,
            (a, b, &mut *c),
            step,
            parts,
        );
        row += R;
    }
    if R == 8 && shape.rows - row >= 5 {
        let at = (row, run);
        self::block::<T, L, N, R, PART>(shape, at, (a, b, c), step, parts);
        return;
    }
    if R > 4 && shape.rows - row >= 4 {
        let at = (row, run);
        self::block::<T, L, N, 4, PART>(
            shape,
            at,
            (a, b, &mut *c),
            step,
            parts,
        );
        row += 4;
    }
    if PART && row > 0 && shape.rows - row == 3 {
        let at = (row - 1, run);
        self::block::<T, L, N, 4, PART>(shape, at, (a, b, c), step, parts);
        return;
    }
    if shape.rows - row >= 2 {
        let at = (row, run);
        self::block::<T, L, N, 2, PART>(
            shape,
            at,
            (a, b, &mut *c),
            step,
            parts,
        );
        row += 2;
    }
    if shape.rows > row {
        let at = (row, run);
        self::block::<T, L, N, 1, PART>(shape, at, (a, b, c), step, parts);
    }
}

/// Writes the cells of `G` rows of `c` from `row` over the run of `N`
/// vectors from `column`, the last of `lanes` lanes: each cell a lane of the
/// sum of its row, summed through `step` over the element of its row of `a`
/// in every lane and the vector of `b` at its place, one row of `b` a step,
/// the last vector read and written through the parts of `parts` where `PART`
/// holds, and for a run of two or four vectors of sixteen lanes every vector
/// written through them in [`self::stores`], the rows in two halves of their
/// own loops, so each loop unrolls whole, each row read from its own start, so
/// the address of its element is one add a step; a row of the block past the
/// last row reads and writes the last row.
#[inline(always)]
fn block<
    T: Copy + Default,
    const L: usize,
    const N: usize,
    const G: usize,
    const PART: bool,
>(
    Shape {
        rows,
        depth,
        strides: [at, down, to],
        ..
    }: Shape,
    (row, (column, lanes)): (usize, (usize, usize)),
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (part, put): (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
) {
    let mut sums = [[[T::default(); L]; N]; G];
    let place = |g: usize| (row + g).min(rows - 1);
    // SAFETY: the rows lie inside the rows of `a`, the extents
    // [`self::product`] cuts `a` to.
    let xs: [*const T; G] =
        array::from_fn(|g| unsafe { a.as_ptr().add(place(g) * at) });
    // SAFETY: [`self::product`] writes every cell of a depth of zero before
    // it reaches a block, so the loop below runs once or more.
    unsafe { hint::assert_unchecked(depth > 0) };
    for k in 0..depth {
        let line = k * down + column;
        // SAFETY: the run lies inside the columns of `b` and `k` inside its
        // rows, the extents [`self::product`] cuts `b` to.
        let ys: [[T; L]; N] = array::from_fn(|v| unsafe {
            let start = line + v * L;
            match PART && v + 1 == N {
                true => part(b.get_unchecked(start..start + lanes)),
                false => b.as_ptr().add(start).cast::<[T; L]>().read(),
            }
        });
        let (top, bottom) = sums.split_at_mut(G / 2);
        for (sum, &from) in top.iter_mut().zip(&xs) {
            // SAFETY: `k` lies inside the columns of `a`, the extents
            // [`self::product`] cuts `a` to.
            let x = [unsafe { *from.add(k) }; L];
            for (acc, &y) in sum.iter_mut().zip(&ys) {
                *acc = step(*acc, x, y);
            }
        }
        for (sum, &from) in bottom.iter_mut().zip(&xs[G / 2..]) {
            // SAFETY: as for the rows above.
            let x = [unsafe { *from.add(k) }; L];
            for (acc, &y) in sum.iter_mut().zip(&ys) {
                *acc = step(*acc, x, y);
            }
        }
    }
    if (N == 2 || N == 4) && L >= 16 {
        let (top, bottom) = sums.split_at(G / 2);
        for (g, sum) in top.iter().enumerate() {
            self::stores::<T, L, N>(&mut *c, place(g) * to + column, sum, put);
        }
        for (g, sum) in (G / 2..).zip(bottom) {
            self::stores::<T, L, N>(&mut *c, place(g) * to + column, sum, put);
        }
        return;
    }
    for (g, sum) in sums.iter().enumerate() {
        let place = place(g) * to + column;
        for (v, &s) in sum.iter().enumerate() {
            // SAFETY: the row and the run lie inside the cells of `c`, the
            // extents [`self::product`] cuts `c` to.
            unsafe {
                let cell = place + v * L;
                match PART && v + 1 == N {
                    true => put(c.get_unchecked_mut(cell..cell + lanes), s),
                    false => c.as_mut_ptr().add(cell).cast::<[T; L]>().write(s),
                }
            }
        }
    }
}

/// Writes each vector of `sum` into the cells of `c` from `place` through
/// `put`, so each write stays one store of a vector.
#[inline(always)]
fn stores<T: Copy, const L: usize, const N: usize>(
    c: &mut [T],
    place: usize,
    sum: &[[T; L]; N],
    put: &impl Fn(&mut [T], [T; L]),
) {
    for (v, &s) in sum.iter().enumerate() {
        let cell = place + v * L;
        // SAFETY: the row and the run lie inside the cells of `c`, the
        // extents [`self::product`] cuts `c` to.
        put(unsafe { c.get_unchecked_mut(cell..cell + L) }, s);
    }
}

/// Writes the cells of the rows of `c` in blocks of four of the product `a ·
/// b` of the extents `shape` for one column of `b` on consecutive elements
/// through [`self::column`], fetching ahead where `a` spans
/// [`consts::STRIDED`] bytes or more, in a function of its own, so its loops
/// hold the registers alone.
#[inline(never)]
fn columns<T: Copy + Default, const L: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sums: (&impl Fn(&[T]) -> [T; L], &impl Fn([T; L], [T; L]) -> [T; L]),
) {
    let far = size_of_val(a) >= consts::STRIDED;
    for row in (0..shape.rows / 4 * 4).step_by(4) {
        let at = (a, b, &mut *c);
        match far {
            true => self::column::<T, L, true>(shape, row, at, step, sums),
            false => self::column::<T, L, false>(shape, row, at, step, sums),
        }
    }
}

/// Writes the cells of four rows of the one column of `c` from `row`, where
/// `b` holds that column on consecutive elements: each cell, over a column of
/// [`consts::PEELED`] bytes or more of a type of eight lanes or fewer, the
/// elements of its row of `a` and of `b` before the first vector of `b` on
/// its bound as one vector of the first chain through `part`, then the sum
/// of the vectors of its row of `a` and of `b` through `step` in two chains
/// of `L` lanes, a pair of vectors a step, each step fetching the pair of the
/// four
/// rows past them where `FETCH` holds, the rows in two halves of their own
/// loops,
/// so each loop unrolls whole, then the elements past the last pair,
/// where they remain, as one vector of the first chain through `part`, and of
/// the second where they pass one vector, where the two chains add through
/// `merge`, then the vectors of the four rows in pairs of lanes through
/// `merge`, two rows into one vector and those two into one, then that
/// vector with its lanes swapped inside each run of the lanes of one row, so
/// the first lane of each run holds the cell of its row.
#[inline(always)]
fn column<T: Copy + Default, const L: usize, const FETCH: bool>(
    Shape {
        depth,
        strides: [at, _, to],
        ..
    }: Shape,
    row: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (part, merge): (
        &impl Fn(&[T]) -> [T; L],
        &impl Fn([T; L], [T; L]) -> [T; L],
    ),
) {
    let peeled = L <= 8 && depth * size_of::<T>() >= consts::PEELED;
    let lead = match peeled {
        true => b.as_ptr().align_offset(size_of::<[T; L]>()).min(depth),
        false => 0,
    };
    let pairs = lead + (depth - lead) / (2 * L) * (2 * L);
    let mut sums = [[[T::default(); L]; 2]; 4];
    if lead > 0 {
        let ys = part(&b[..lead]);
        for (g, sum) in sums.iter_mut().enumerate() {
            sum[0] = step(sum[0], part(&a[(row + g) * at..][..lead]), ys);
        }
    }
    for k in (lead..pairs).step_by(2 * L) {
        // SAFETY: the pair lies inside the depth, the extents
        // [`self::product`] cuts `a` and `b` to.
        let ys: [[T; L]; 2] = array::from_fn(|v| unsafe {
            b.as_ptr().add(k + v * L).cast::<[T; L]>().read()
        });
        let (top, bottom) = sums.split_at_mut(2);
        if FETCH {
            for g in 4..8 {
                for v in 0..2 {
                    let next = (row + g) * at + k + v * L;
                    memory::__fetch(a.as_ptr().wrapping_add(next).cast());
                }
            }
        }
        for (g, sum) in top.iter_mut().enumerate() {
            for (v, acc) in sum.iter_mut().enumerate() {
                // SAFETY: the pair lies inside the row `row + g` of `a`, the
                // extents [`self::product`] cuts `a` to.
                let x = unsafe {
                    let at = a.as_ptr().add((row + g) * at + k + v * L);
                    at.cast::<[T; L]>().read()
                };
                *acc = step(*acc, x, ys[v]);
            }
        }
        for (g, sum) in (2..).zip(bottom.iter_mut()) {
            for (v, acc) in sum.iter_mut().enumerate() {
                // SAFETY: as for the rows above.
                let x = unsafe {
                    let at = a.as_ptr().add((row + g) * at + k + v * L);
                    at.cast::<[T; L]>().read()
                };
                *acc = step(*acc, x, ys[v]);
            }
        }
    }
    let rest = |from: &[T], v: usize| {
        let start = (pairs + v * L).min(depth);
        // SAFETY: `start` and the end lie inside the depth, which `from`
        // holds.
        part(unsafe { from.get_unchecked(start..(start + L).min(depth)) })
    };
    let ys = [rest(b, 0), rest(b, 1)];
    let rows: [[T; L]; 4] = array::from_fn(|g| {
        let [mut p, mut q] = sums[g];
        if pairs < depth {
            let cell = (row + g) * at;
            // SAFETY: the row `row + g` lies inside the rows of `a`, the
            // extents [`self::product`] cuts `a` to.
            let xs = unsafe { a.get_unchecked(cell..cell + depth) };
            p = step(p, rest(xs, 0), ys[0]);
            if pairs + L < depth {
                q = step(q, rest(xs, 1), ys[1]);
            }
        }
        merge(p, q)
    });
    let pair = |x: [T; L], y: [T; L]| {
        let half = |odd: usize| -> [T; L] {
            array::from_fn(|k| match k < L / 2 {
                true => x[2 * k + odd],
                false => y[2 * k + odd - L],
            })
        };
        merge(half(0), half(1))
    };
    let mut all = pair(pair(rows[0], rows[1]), pair(rows[2], rows[3]));
    let (width, mut span) = (L / 4, 1);
    while span < width {
        all = merge(all, array::from_fn(|k| all[k ^ span]));
        span *= 2;
    }
    for g in 0..4 {
        // SAFETY: the cell of the row `row + g` lies inside `c`, the extents
        // [`self::product`] cuts `c` to.
        unsafe { *c.get_unchecked_mut((row + g) * to) = all[g * width] };
    }
}

/// Writes the cells of the rows of `c` of the product `a · b` of the extents
/// `shape` of `C` columns, `C` below `L` and dividing it, where `b` holds its
/// rows one after the other: over four columns and a depth of whole steps of
/// `L / 2` rows the rows in blocks of eight for eight lanes, then of four,
/// through [`self::eights`], else in blocks of four through
/// [`self::narrow`], then one by one through [`self::narrow`], in a function
/// of its own, so its loops hold the registers alone.
#[inline(never)]
fn narrows<T: Copy + Default, const L: usize, const C: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sums: (
        &impl Fn(T, T) -> T,
        &impl Fn(&[T]) -> [T; L],
        &impl Fn([T; L], [T; L]) -> [T; L],
    ),
) {
    let eights = C == 4 && L >= 8 && shape.depth.is_multiple_of(L / 2);
    let octets = shape.rows / 8 * 8 * usize::from(eights && L <= 8);
    let blocks = shape.rows / 4 * 4;
    for row in (0..octets).step_by(8) {
        let at = (a, b, &mut *c);
        self::eights::<T, L, 8>(shape, row, at, step, sums.2);
    }
    for row in (octets..blocks).step_by(4) {
        if eights {
            let at = (a, b, &mut *c);
            self::eights::<T, L, 4>(shape, row, at, step, sums.2);
            continue;
        }
        self::narrow::<T, L, C, 4, 2>(shape, row, (a, b, &mut *c), step, sums);
    }
    for row in blocks..shape.rows {
        self::narrow::<T, L, C, 1, 4>(shape, row, (a, b, &mut *c), step, sums);
    }
}

/// Writes the cells of `Q` rows of `c` from `row` over its `C` columns: each
/// vector of `b` holds `high = L / C` of its rows from `k` on, its lanes
/// moved once a step for every row of the block so lane `l` holds row `k + l
/// % high` of column `l / high`, and each vector of a row of `a` the `high`
/// elements of that row from `k` on in every `high` lanes, one load through
/// [`self::spread`], so each lane sums the products of one column through
/// `step` in `V` chains, `V` vectors a step, then the vectors past the last
/// step in the first chain, then the rows past the last vector in one vector
/// through `part` whose lanes past the depth hold zero, the rows of the block
/// in two halves of their own loops, so each loop unrolls whole; the chains
/// add through `merge`; where `high` rows or more of the block remain, the
/// lanes of each pair of rows add in pairs through `merge`, level by level,
/// so each vector holds the cells of `high` rows one row after the other,
/// one store of the vector where the rows of `c` lie one after the other,
/// else the lanes of each column move to the places of that column in each
/// `C` lanes and the lanes add in halves through `add` down to `C` lanes, one
/// a column.
#[inline(always)]
fn narrow<
    T: Copy + Default,
    const L: usize,
    const C: usize,
    const Q: usize,
    const V: usize,
>(
    Shape {
        depth,
        strides: [at, _, to],
        ..
    }: Shape,
    row: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (add, part, merge): (
        &impl Fn(T, T) -> T,
        &impl Fn(&[T]) -> [T; L],
        &impl Fn([T; L], [T; L]) -> [T; L],
    ),
) {
    let high = L / C;
    let (lines, steps) = (depth / high * high, depth / (V * high) * (V * high));
    let moved = |ys: [T; L]| -> [T; L] {
        array::from_fn(|l| ys[l % high * C + l / high])
    };
    // SAFETY: each caller below passes a `k` whose `high` rows of `b` from
    // `k` on lie inside the depth, and the rows `row + g` lie inside the
    // rows of `a`, the extents [`self::product`] cuts `a` and `b` to.
    let y = |k: usize| unsafe {
        moved(b.as_ptr().add(k * C).cast::<[T; L]>().read())
    };
    let x = |g: usize, k: usize| -> [T; L] {
        // SAFETY: as for `y`, the `high` elements from `k` on lying inside
        // the depth.
        unsafe {
            let from = a.as_ptr().add((row + g) * at + k);
            match high {
                2 => self::spread::<T, L, 2>(from),
                4 => self::spread::<T, L, 4>(from),
                _ => self::spread::<T, L, 8>(from),
            }
        }
    };
    let mut sums = [[[T::default(); L]; V]; Q];
    for k in (0..steps).step_by(V * high) {
        let ys: [[T; L]; V] = array::from_fn(|v| y(k + v * high));
        let (top, bottom) = sums.split_at_mut(Q / 2);
        for (g, sum) in top.iter_mut().enumerate() {
            for (v, (acc, &y)) in sum.iter_mut().zip(&ys).enumerate() {
                *acc = step(*acc, x(g, k + v * high), y);
            }
        }
        for (g, sum) in (Q / 2..).zip(bottom.iter_mut()) {
            for (v, (acc, &y)) in sum.iter_mut().zip(&ys).enumerate() {
                *acc = step(*acc, x(g, k + v * high), y);
            }
        }
    }
    for k in (steps..lines).step_by(high) {
        let ys = y(k);
        for (g, sum) in sums.iter_mut().enumerate() {
            sum[0] = step(sum[0], x(g, k), ys);
        }
    }
    if lines < depth {
        let ys = moved(part(&b[lines * C..depth * C]));
        for (g, sum) in sums.iter_mut().enumerate() {
            let from = (row + g) * at + lines;
            let xs = part(&a[from..from + depth - lines]);
            sum[0] = step(sum[0], array::from_fn(|l| xs[l % high]), ys);
        }
    }
    let rows: [[T; L]; Q] = array::from_fn(|g| {
        sums[g][1..]
            .iter()
            .fold(sums[g][0], |lanes, &x| merge(lanes, x))
    });
    if high <= Q {
        let pair = |x: [T; L], y: [T; L]| {
            let half = |odd: usize| -> [T; L] {
                array::from_fn(|k| match k < L / 2 {
                    true => x[2 * k + odd],
                    false => y[2 * k + odd - L],
                })
            };
            merge(half(0), half(1))
        };
        let (mut vectors, mut count, mut span) = (rows, Q, 1);
        while span < high {
            for i in 0..count / 2 {
                vectors[i] = pair(vectors[2 * i], vectors[2 * i + 1]);
            }
            (count, span) = (count / 2, span * 2);
        }
        if to == C {
            for (i, &lanes) in vectors[..count].iter().enumerate() {
                let cell = (row + i * span) * to;
                // SAFETY: the `span` rows from `row + i * span` lie inside the
                // rows of the block, each of `C` cells one after the other,
                // inside the cells of `c`, the extents [`self::product`] cuts
                // `c` to.
                unsafe {
                    c.as_mut_ptr().add(cell).cast::<[T; L]>().write(lanes)
                };
            }
            return;
        }
        for (i, lanes) in vectors[..count].iter().enumerate() {
            for (r, lanes) in lanes.as_chunks::<C>().0.iter().enumerate() {
                let cells = c[(row + i * span + r) * to..][..C].iter_mut();
                for (cell, &lane) in cells.zip(lanes) {
                    *cell = lane;
                }
            }
        }
        return;
    }
    if C == 2 && high == 8 && L == 16 && to == C && Q % 2 == 0 {
        let fold = |x: [T; L], span: usize| -> [T; L] {
            array::from_fn(|l| add(x[l], x[l ^ span]))
        };
        for (g, pair) in rows.as_chunks::<2>().0.iter().enumerate() {
            let [top, bottom] = pair.map(|it| fold(it, 4));
            let both = array::from_fn(|l| [top, bottom][l / 4 % 2][l]);
            let lanes = fold(fold(both, 2), 1);
            let cells = &mut c[(row + 2 * g) * to..][..2 * C];
            for (cell, l) in cells.iter_mut().zip([0, 8, 4, 12]) {
                *cell = lanes[l];
            }
        }
        return;
    }
    for (g, &lanes) in rows.iter().enumerate() {
        let mut lanes: [T; L] = array::from_fn(|l| lanes[l % C * high + l / C]);
        let mut half = L / 2;
        while half >= C {
            for k in 0..half {
                lanes[k] = add(lanes[k], lanes[k + half]);
            }
            half /= 2;
        }
        let cells = c[(row + g) * to..][..C].iter_mut();
        for (cell, &lane) in cells.zip(&lanes) {
            *cell = lane;
        }
    }
}

/// Writes the cells of `Q` rows of `c` from `row` over its four columns,
/// where `b` holds its rows one after the other over a depth of whole steps
/// of `L / 2` rows: each step moves the two vectors of `b` of its rows once
/// into two vectors of two columns each, lane `l` holding row `k + l % (L /
/// 2)` of column `l / (L / 2)` of its pair, and each vector of a row of `a`
/// holds the `L / 2` elements of that row from `k` on in both halves, one
/// load through [`self::spread`], so one load of `a` serves two products and
/// each lane sums the products of one column through `step`, the rows in two
/// halves of their own loops, so each loop unrolls whole; then the lanes of
/// the two vectors of each row add in pairs through `merge`, so the vector of
/// each row holds `L / 4` lanes of each column one column after the other,
/// and the lanes of each pair of rows add in pairs, level by level, into
/// vectors of `L / 4` rows one row after the other, one store of each where
/// the rows of `c` lie one after the other, else one cell a lane.
#[inline(always)]
fn eights<T: Copy + Default, const L: usize, const Q: usize>(
    Shape {
        depth,
        strides: [at, _, to],
        ..
    }: Shape,
    row: usize,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    merge: &impl Fn([T; L], [T; L]) -> [T; L],
) {
    let pair = |x: [T; L], y: [T; L]| {
        let half = |odd: usize| -> [T; L] {
            array::from_fn(|k| match k < L / 2 {
                true => x[2 * k + odd],
                false => y[2 * k + odd - L],
            })
        };
        merge(half(0), half(1))
    };
    let mut sums = [[[T::default(); L]; 2]; Q];
    let (rows, quarter) = (L / 2, L / 4);
    let moved = |[low, high]: [[T; L]; 2]| -> [[T; L]; 2] {
        array::from_fn(|p| {
            array::from_fn(|l| {
                let (at, column) = (l % rows, 2 * p + l / rows);
                match at < quarter {
                    true => low[at * 4 + column],
                    false => high[(at - quarter) * 4 + column],
                }
            })
        })
    };
    // SAFETY: each `k` below holds `L / 2` rows of `b` from `k` on inside the
    // depth, and the rows `row + g` and their `L / 2` elements from `k` on
    // inside the rows of `a`, the extents [`self::product`] cuts `a` and `b`
    // to.
    let whole = |k: usize| unsafe {
        let from = b.as_ptr().add(k * 4).cast::<[T; L]>();
        let xs: [[T; L]; Q] = array::from_fn(|g| {
            let from = a.as_ptr().add((row + g) * at + k);
            match rows {
                4 => self::spread::<T, L, 4>(from),
                _ => self::spread::<T, L, 8>(from),
            }
        });
        ([from.read(), from.add(1).read()], xs)
    };
    for k in (0..depth).step_by(rows) {
        let (ys, xs) = whole(k);
        let ys = moved(ys);
        let (top, bottom) = sums.split_at_mut(Q / 2);
        for (sum, &x) in top.iter_mut().zip(&xs) {
            for (acc, &y) in sum.iter_mut().zip(&ys) {
                *acc = step(*acc, x, y);
            }
        }
        for (sum, &x) in bottom.iter_mut().zip(&xs[Q / 2..]) {
            for (acc, &y) in sum.iter_mut().zip(&ys) {
                *acc = step(*acc, x, y);
            }
        }
    }
    let mut vectors: [[T; L]; Q] =
        array::from_fn(|g| pair(sums[g][0], sums[g][1]));
    let (mut count, mut span) = (Q, 1);
    while span < quarter {
        for i in 0..count / 2 {
            vectors[i] = pair(vectors[2 * i], vectors[2 * i + 1]);
        }
        (count, span) = (count / 2, span * 2);
    }
    let vectors: &[[T; L]] = &vectors[..count];
    if to == 4 {
        for (i, &lanes) in vectors.iter().enumerate() {
            // SAFETY: the four rows from `row`, each of four cells one after
            // the other, lie inside the cells of `c`, the extents
            // [`self::product`] cuts `c` to.
            unsafe {
                let cell = c.as_mut_ptr().add((row + i * span) * 4);
                cell.cast::<[T; L]>().write(lanes);
            }
        }
        return;
    }
    for (n, &lane) in vectors.as_flattened().iter().enumerate() {
        c[(row + n / 4) * to + n % 4] = lane;
    }
}

/// Answers the `N` elements from `from` on in every `N` lanes of a vector of
/// `L` lanes, read through one load.
///
/// # Safety
///
/// `from` points to `N` elements one after the other.
#[inline(always)]
unsafe fn spread<T: Copy, const L: usize, const N: usize>(
    from: *const T,
) -> [T; L] {
    // SAFETY: the caller passes `N` elements from `from` on.
    let xs = unsafe { from.cast::<[T; N]>().read() };
    array::from_fn(|l| xs[l % N])
}

/// Writes the one row of `c` where `a` holds one row and `c` fewer vectors
/// than the line path of [`consts::LINED`] takes: a row of five to eight
/// vectors in one run of one chain, its last vector through the parts, so
/// `b` reads once in the order of its elements; else the columns in runs of
/// four vectors, then the vectors past the last run in one run, then the
/// lanes past the last vector, each run through [`self::chained`] in chains
/// over the rows of `b`, eight vectors of sums for runs of one, two and four
/// vectors, in a function of its own, so its loops hold the registers alone.
#[inline(never)]
fn single<T: Copy + Default, const L: usize>(
    shape: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    sums: (
        &impl Fn(T, T) -> T,
        (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
    ),
) {
    let columns = shape.columns;
    let (vectors, at) = ((columns - 1) / L + 1, (a, b, &mut *c));
    let run = (0, columns - (vectors - 1) * L);
    match vectors {
        5 => {
            return self::chained::<T, L, 5, 1, true>(
                shape, run, at, step, sums,
            );
        }
        6 => {
            return self::chained::<T, L, 6, 1, true>(
                shape, run, at, step, sums,
            );
        }
        7 => {
            return self::chained::<T, L, 7, 1, true>(
                shape, run, at, step, sums,
            );
        }
        8 => {
            return self::chained::<T, L, 8, 1, true>(
                shape, run, at, step, sums,
            );
        }
        _ => {}
    }
    let (quads, whole) = (columns / (4 * L) * (4 * L), columns / L * L);
    for column in (0..quads).step_by(4 * L) {
        let (run, at) = ((column, L), (a, b, &mut *c));
        self::chained::<T, L, 4, 2, false>(shape, run, at, step, sums);
    }
    let (run, at) = ((quads, L), (a, b, &mut *c));
    match (whole - quads) / L {
        3 => self::chained::<T, L, 3, 2, false>(shape, run, at, step, sums),
        2 => self::chained::<T, L, 2, 4, false>(shape, run, at, step, sums),
        1 => self::chained::<T, L, 1, 8, false>(shape, run, at, step, sums),
        _ => {}
    }
    if columns > whole {
        let run = (whole, columns - whole);
        self::chained::<T, L, 1, 8, true>(shape, run, (a, b, c), step, sums);
    }
}

/// Writes the cells of the one row of `c` over the run of `N` vectors from
/// the first place of `run`, the lanes of its last vector through the parts
/// of `parts` where `PART` holds, as many as the second place of `run` names:
/// each cell a lane of the sum over the rows of `b` of the element of `a` at
/// the place of the row in every lane times the vector of that row at its
/// place through `step`, in `K` chains, each over every `K`-th row of `b`,
/// the chains in two halves of their own loops, so each loop unrolls whole,
/// one chain fetching each line of its run of the row [`consts::AHEAD`] rows
/// past each row of `b`, the rows past the last `K` rows in the first chain,
/// then the chains summed lane by lane through `add`.
#[inline(always)]
fn chained<
    T: Copy + Default,
    const L: usize,
    const N: usize,
    const K: usize,
    const PART: bool,
>(
    Shape {
        depth,
        strides: [_, down, _],
        ..
    }: Shape,
    (column, lanes): (usize, usize),
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (add, (part, put)): (
        &impl Fn(T, T) -> T,
        (&impl Fn(&[T]) -> [T; L], &impl Fn(&mut [T], [T; L])),
    ),
) {
    // SAFETY: each caller below passes a `k` inside the depth, and the run
    // lies inside the columns of `b`, the extents [`self::product`] cuts `b`
    // to.
    let y = |k: usize, v: usize| -> [T; L] {
        let line = k * down + column + v * L;
        unsafe {
            match PART && v + 1 == N {
                true => part(b.get_unchecked(line..line + lanes)),
                false => b.as_ptr().add(line).cast::<[T; L]>().read(),
            }
        }
    };
    let mut sums = [[[T::default(); L]; N]; K];
    let steps = depth / K * K;
    for k in (0..steps).step_by(K) {
        for v in (0..N).filter(|_| K == 1) {
            let line = (k + consts::AHEAD) * down + column + v * L;
            memory::__fetch(b.as_ptr().wrapping_add(line).cast());
        }
        let (left, right) = sums.split_at_mut(K / 2);
        for (j, chain) in left.iter_mut().enumerate() {
            // SAFETY: `k + j` lies inside the depth, which `a` holds.
            let x = [unsafe { *a.get_unchecked(k + j) }; L];
            for (v, acc) in chain.iter_mut().enumerate() {
                *acc = step(*acc, x, y(k + j, v));
            }
        }
        for (j, chain) in (K / 2..).zip(right.iter_mut()) {
            // SAFETY: as for the chains above.
            let x = [unsafe { *a.get_unchecked(k + j) }; L];
            for (v, acc) in chain.iter_mut().enumerate() {
                *acc = step(*acc, x, y(k + j, v));
            }
        }
    }
    for (k, &x) in (steps..).zip(&a[steps..depth]) {
        let x = [x; L];
        for (v, acc) in sums[0].iter_mut().enumerate() {
            *acc = step(*acc, x, y(k, v));
        }
    }
    let mut total = sums[0];
    for chain in &sums[1..] {
        for (acc, s) in total.iter_mut().zip(chain) {
            *acc = array::from_fn(|l| add(acc[l], s[l]));
        }
    }
    for (v, s) in total.into_iter().enumerate() {
        // SAFETY: the run lies inside the cells of `c`, the extents
        // [`self::product`] cuts `c` to.
        unsafe {
            let at = column + v * L;
            match PART && v + 1 == N {
                true => put(c.get_unchecked_mut(at..at + lanes), s),
                false => c.as_mut_ptr().add(at).cast::<[T; L]>().write(s),
            }
        }
    }
}

/// Writes the one column of `c` where `b` holds that column on fewer
/// consecutive elements than one vector: each cell the lanes of the products
/// of its row of `a` and of `b` through `part` and `step` from zero, summed in
/// halves through `add`, in a function of its own, so its loop holds the
/// registers alone.
#[inline(never)]
fn short<T: Copy + Default, const L: usize>(
    Shape {
        rows,
        depth,
        strides: [at, _, to],
        ..
    }: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (add, part): (&impl Fn(T, T) -> T, &impl Fn(&[T]) -> [T; L]),
) {
    let ys = part(&b[..depth]);
    for row in 0..rows {
        let xs = part(&a[row * at..][..depth]);
        let mut lanes = step([T::default(); L], xs, ys);
        let mut half = L / 2;
        while half > 0 {
            for k in 0..half {
                lanes[k] = add(lanes[k], lanes[k + half]);
            }
            half /= 2;
        }
        c[row * to] = lanes[0];
    }
}

/// Writes the one column of `c` where `b` holds that column on `D`
/// consecutive elements and `a` its rows of `D` elements one after the
/// other: each vector of `a` holds `L / D` of its rows and `b` its `D`
/// elements in each `D` lanes, so each `D` lanes sum the products of one row
/// through `step` from zero, then the rows past the last vector through
/// `part`, each cell the sum of the `D` lanes of its row through `add`, in a
/// function of its own, so its loop holds the registers alone.
#[inline(never)]
fn shorts<T: Copy + Default, const L: usize, const D: usize>(
    Shape {
        rows,
        strides: [_, _, to],
        ..
    }: Shape,
    (a, b, c): (&[T], &[T], &mut [T]),
    step: &impl Fn([T; L], [T; L], [T; L]) -> [T; L],
    (add, part): (&impl Fn(T, T) -> T, &impl Fn(&[T]) -> [T; L]),
) {
    let high = L / D;
    let (ys, zero) = (array::from_fn(|l| b[l % D]), [T::default(); L]);
    let mut put = |row: usize, lanes: [T; L], count: usize| {
        for (g, cells) in
            lanes.as_chunks::<D>().0.iter().take(count).enumerate()
        {
            let sum = cells[1..].iter().fold(cells[0], |s, &x| add(s, x));
            c[(row + g) * to] = sum;
        }
    };
    let whole = rows / high * high;
    for row in (0..whole).step_by(high) {
        // SAFETY: the `high` rows from `row` lie inside the rows of `a`, the
        // extents [`self::product`] cuts `a` to.
        let xs = unsafe { a.as_ptr().add(row * D).cast::<[T; L]>().read() };
        put(row, step(zero, xs, ys), high);
    }
    if whole < rows {
        let xs = part(&a[whole * D..rows * D]);
        put(whole, step(zero, xs, ys), rows - whole);
    }
}
