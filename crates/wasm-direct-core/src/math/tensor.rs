use core::{
    marker::PhantomData,
    ops::{Add, Mul},
};

use super::{
    consts::{CUBE_RANK, MATRIX_RANK, ONE, TILE_EDGE, ZERO},
    shape::{Bounded, Dimension, Dynamic, Hypercube, Matrix, Shape, Static},
};

/// A checked tensor over caller-owned storage.
///
/// `R` bounds rank, `T` selects the element type (including `Option<T>`),
/// `B` selects storage (`[T; N]`, `&[T]`, or `&mut [T]`), and `S` constrains
/// dimensions. Dynamic shapes never allocate. A dynamic dtype can be a
/// caller-defined enum: `map_into` makes conversion explicit.
///
/// Strides count elements, not bytes; no native-endian serialization or
/// architecture-specific pointer representation enters the interface.
#[derive(Debug)]
pub struct Tensor<const R: usize, T, B, S = Dynamic<R>> {
    storage: B,
    dimensions: [usize; R],
    strides: [usize; R],
    rank: usize,
    len: usize,
    marker: PhantomData<(T, S)>,
}

impl<const R: usize, T, B: Clone, S> Clone for Tensor<R, T, B, S> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            storage: self.storage.clone(),
            dimensions: self.dimensions,
            strides: self.strides,
            rank: self.rank,
            len: self.len,
            marker: PhantomData,
        }
    }
}

/// A const-sized owned tile, with independently constrained dimensions.
pub type Tile<const R: usize, const N: usize, T, S = Dynamic<R>> =
    Tensor<R, T, [T; N], S>;

/// A cube with a statically known edge and generic storage/element types.
pub type Cube<const N: usize, T, B> =
    Tensor<CUBE_RANK, T, B, Hypercube<Static<N>>>;

/// One element type the product of the matrix extension set carries.
pub trait Product:
    Copy + Default + Add<Output = Self> + Mul<Output = Self>
{
    /// Answers the sum of the products of each pair of elements of `a` and
    /// `b` with the dot product of the matrix extension set.
    #[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
    fn dot(a: &[Self], b: &[Self]) -> Self;

    /// Writes the product of `a` and `b` over `shape` into `c` with the
    /// product of the matrix extension set.
    #[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
    fn gemm(
        shape: polyasm_plugin_matrix::Shape,
        a: &[Self],
        b: &[Self],
        c: &mut [Self],
    );

    /// Answers the sum of the elements of `a` with the sum of the matrix
    /// extension set.
    #[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
    fn sum(a: &[Self]) -> Self;
}

/// Declares each element type of the matrix extension set a [`Product`],
/// and on PolyASM the dot product, the product and the sum of the set over
/// it.
macro_rules! products {
    ($($ty:ident => $dot:ident, $gemm:ident, $sum:ident;)+) => {$(
        impl Product for $ty {
            #[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
            fn dot(a: &[Self], b: &[Self]) -> Self {
                polyasm_plugin_matrix::$dot(a, b)
            }

            #[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
            fn gemm(
                shape: polyasm_plugin_matrix::Shape,
                a: &[Self],
                b: &[Self],
                c: &mut [Self],
            ) {
                polyasm_plugin_matrix::$gemm(shape, a, b, c);
            }

            #[cfg(all(not(feature = "polyasm-portable-math"), target_abi = "polyasm"))]
            fn sum(a: &[Self]) -> Self {
                polyasm_plugin_matrix::$sum(a)
            }
        }
    )+};
}

products! {
    i32 => __dot_i32, __gemm_i32, __sum_i32;
    i64 => __dot_i64, __gemm_i64, __sum_i64;
    f32 => __dot_f32, __gemm_f32, __sum_f32;
    f64 => __dot_f64, __gemm_f64, __sum_f64;
}

/// Matrix multiplication specialized once for a const tile edge.
#[derive(Copy, Clone, Debug)]
pub struct Matmul<const TILE: usize = TILE_EDGE>;

impl<const TILE: usize> Matmul<TILE> {
    /// Multiplies any checked matrix shapes. Types are inferred at the call.
    #[inline]
    pub fn apply<T, U, V, A, B, C, S, O, P, F, G>(
        left: &Tensor<MATRIX_RANK, T, A, S>,
        right: &Tensor<MATRIX_RANK, U, B, O>,
        output: &mut Tensor<MATRIX_RANK, V, C, P>,
        identity: V,
        multiply: F,
        add: G,
    ) -> Option<()>
    where
        A: AsRef<[T]>,
        B: AsRef<[U]>,
        C: AsRef<[V]> + AsMut<[V]>,
        S: Shape<MATRIX_RANK>,
        O: Shape<MATRIX_RANK>,
        P: Shape<MATRIX_RANK>,
        V: Copy,
        F: FnMut(&T, &U) -> V,
        G: FnMut(V, V) -> V,
    {
        matmul::<TILE, _, _, _, _, _, _, _, _, _, _, _>(
            left, right, output, identity, multiply, add,
        )
    }

    /// Carries `(M,K) × (K,N) → (M,N)` through the type checker.
    /// Static axis mismatches fail to compile; runtime extents remain checked.
    ///
    /// ```compile_fail
    /// use wasm_direct_core::math::{
    ///     shape::{Matrix, Static}, tensor::{Matmul, Tensor},
    /// };
    /// let a = Tensor::<2, _, _, Matrix<Static<2>, Static<3>>>::new(
    ///     [1u32; 6], &[2, 3]).unwrap();
    /// let b = Tensor::<2, _, _, Matrix<Static<4>, Static<2>>>::new(
    ///     [1u32; 8], &[4, 2]).unwrap();
    /// let mut c = Tensor::<2, _, _, Matrix<Static<2>, Static<2>>>::new(
    ///     [0u32; 4], &[2, 2]).unwrap();
    /// Matmul::<2>::typed(&a, &b, &mut c, 0, |a,b| a*b, |a,b| a+b);
    /// ```
    #[inline]
    pub fn typed<T, U, V, A, B, C, M, K, N, F, G>(
        left: &Tensor<MATRIX_RANK, T, A, Matrix<M, K>>,
        right: &Tensor<MATRIX_RANK, U, B, Matrix<K, N>>,
        output: &mut Tensor<MATRIX_RANK, V, C, Matrix<M, N>>,
        identity: V,
        multiply: F,
        add: G,
    ) -> Option<()>
    where
        A: AsRef<[T]>,
        B: AsRef<[U]>,
        C: AsRef<[V]> + AsMut<[V]>,
        M: Dimension,
        K: Dimension,
        N: Dimension,
        V: Copy,
        F: FnMut(&T, &U) -> V,
        G: FnMut(V, V) -> V,
    {
        Self::apply(left, right, output, identity, multiply, add)
    }

    /// Carries the product `(M,K) × (K,N) → (M,N)` of one element type of
    /// the matrix extension set as `typed` carries it with `*` and `+`. On
    /// PolyASM, rows of unit column stride go to the product of the matrix
    /// extension set, whose sums keep the same order.
    #[inline]
    pub fn product<T, A, B, C, M, K, N>(
        left: &Tensor<MATRIX_RANK, T, A, Matrix<M, K>>,
        right: &Tensor<MATRIX_RANK, T, B, Matrix<K, N>>,
        output: &mut Tensor<MATRIX_RANK, T, C, Matrix<M, N>>,
    ) -> Option<()>
    where
        T: Product,
        A: AsRef<[T]>,
        B: AsRef<[T]>,
        C: AsRef<[T]> + AsMut<[T]>,
        M: Dimension,
        K: Dimension,
        N: Dimension,
    {
        cfg_select! {
            all(not(feature = "polyasm-portable-math"), target_abi = "polyasm") =>
            {
                let [m, k] = left.dimensions;
                let n = right.dimensions[ONE];
                let strides = [left.strides, right.strides, output.strides];
                if TILE == ZERO
                    || left.rank != MATRIX_RANK
                    || right.rank != MATRIX_RANK
                    || output.rank != MATRIX_RANK
                    || right.dimensions[ZERO] != k
                    || output.dimensions() != [m, n]
                {
                    return None;
                }
                if strides.iter().all(|stride| stride[ONE] == ONE) {
                    let shape = polyasm_plugin_matrix::Shape {
                        rows: m,
                        columns: n,
                        depth: k,
                        strides: strides.map(|stride| stride[ZERO]),
                    };
                    let (a, b) = (left.as_slice(), right.as_slice());
                    let c = output.storage.as_mut();
                    T::gemm(shape, a, b, c);
                    return Some(());
                }
            }
            _ => {}
        }
        Self::typed(left, right, output, T::default(), |a, b| *a * *b, T::add)
    }
}

impl<const R: usize, T, B: AsRef<[T]>, S: Shape<R>> Tensor<R, T, B, S> {
    /// Borrows the backing storage. A permuted view need not be contiguous.
    #[inline]
    pub fn as_slice(&self) -> &[T] {
        self.storage.as_ref()
    }

    /// Returns the active dimensions; unused rank capacity is not exposed.
    #[inline]
    pub fn dimensions(&self) -> &[usize] {
        &self.dimensions[..self.rank]
    }

    /// Folds in logical row-major order. An empty tensor returns `initial`.
    /// With `None`, the first element initializes the accumulator.
    #[inline]
    pub fn fold<F>(&self, initial: Option<T>, mut f: F) -> Option<T>
    where
        T: Copy,
        F: FnMut(T, T) -> T,
    {
        let mut result = initial;
        for index in ZERO..self.len {
            let value = *self.get_linear(index)?;
            result = Some(match result {
                Some(acc) => f(acc, value),
                None => value,
            });
        }
        result
    }

    /// Returns an element, or `None` for invalid rank or coordinates.
    #[inline]
    pub fn get(&self, index: &[usize]) -> Option<&T> {
        self.storage.as_ref().get(self.offset(index)?)
    }

    /// Returns an element in logical row-major order, including strided views.
    #[inline]
    pub fn get_linear(&self, index: usize) -> Option<&T> {
        self.storage.as_ref().get(self.linear_offset(index)?)
    }

    /// Returns the owned storage or original borrow.
    #[inline]
    pub fn into_inner(self) -> B {
        self.storage
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == ZERO
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn linear_offset(&self, mut index: usize) -> Option<usize> {
        if index >= self.len {
            return None;
        }
        if <B as super::storage::Layout<T>>::CONTIGUOUS {
            return Some(index);
        }
        let mut offset = ZERO;
        for axis in (ZERO..self.rank).rev() {
            let dimension = self.dimensions[axis];
            offset += (index % dimension) * self.strides[axis];
            index /= dimension;
        }
        Some(offset)
    }

    /// Fuses elementwise work into one traversal with no intermediate tensor.
    /// Shape errors are checked before any output is written.
    #[inline]
    pub fn map_into<U, C, O, F>(
        &self,
        output: &mut Tensor<R, U, C, O>,
        mut f: F,
    ) -> Option<()>
    where
        C: AsRef<[U]> + AsMut<[U]>,
        O: Shape<R>,
        F: FnMut(&T) -> U,
    {
        if self.dimensions() != output.dimensions() {
            return None;
        }
        for index in ZERO..self.len {
            let value = f(self.get_linear(index)?);
            *output.get_linear_mut(index)? = value;
        }
        Some(())
    }

    /// Validates shape, capacity and all address arithmetic once at entry.
    /// An empty dimension yields an empty tensor; rank zero yields a scalar.
    #[inline(always)]
    pub fn new(storage: B, dimensions: &[usize]) -> Option<Self> {
        let rank = dimensions.len();
        if rank > R || !S::matches(dimensions) {
            return None;
        }
        let mut dims = [ONE; R];
        let mut strides = [ZERO; R];
        for (axis, &dimension) in dimensions.iter().enumerate() {
            dims[axis] = dimension;
        }
        let mut len = ONE;
        if dimensions.contains(&ZERO) {
            len = ZERO;
        } else {
            for axis in (ZERO..rank).rev() {
                strides[axis] = len;
                len = len.checked_mul(dims[axis])?;
            }
        }
        if storage.as_ref().len() != len {
            return None;
        }
        Some(Self {
            storage,
            dimensions: dims,
            strides,
            rank,
            len,
            marker: PhantomData,
        })
    }

    #[inline]
    fn offset(&self, index: &[usize]) -> Option<usize> {
        if index.len() != self.rank {
            return None;
        }
        let mut offset = ZERO;
        for (axis, &coordinate) in index.iter().enumerate() {
            if coordinate >= self.dimensions[axis] {
                return None;
            }
            offset += coordinate * self.strides[axis];
        }
        Some(offset)
    }

    /// Creates a zero-copy immutable permutation. Repeated axes are rejected.
    #[inline]
    pub fn permute(
        &self,
        axes: &[usize],
    ) -> Option<Tensor<R, T, &[T], Bounded>> {
        if axes.len() != self.rank {
            return None;
        }
        let mut dimensions = [ONE; R];
        let mut strides = [ZERO; R];
        let mut seen = [false; R];
        for (index, &axis) in axes.iter().enumerate() {
            if axis >= self.rank || seen[axis] {
                return None;
            }
            seen[axis] = true;
            dimensions[index] = self.dimensions[axis];
            strides[index] = self.strides[axis];
        }
        Some(Tensor {
            storage: self.as_slice(),
            dimensions,
            strides,
            rank: self.rank,
            len: self.len,
            marker: PhantomData,
        })
    }

    #[inline]
    pub const fn rank(&self) -> usize {
        self.rank
    }

    /// Reduces one axis into an output with that axis removed.
    /// The caller supplies the identity, including `None` for nullable data.
    #[inline]
    pub fn reduce_into<const Q: usize, U, C, O, F>(
        &self,
        axis: usize,
        output: &mut Tensor<Q, U, C, O>,
        identity: U,
        mut fold: F,
    ) -> Option<()>
    where
        U: Copy,
        C: AsRef<[U]> + AsMut<[U]>,
        O: Shape<Q>,
        F: FnMut(U, &T) -> U,
    {
        if axis >= self.rank || output.rank != self.rank - ONE {
            return None;
        }
        for source in ZERO..self.rank {
            if source != axis {
                let destination =
                    if source < axis { source } else { source - ONE };
                if self.dimensions[source] != output.dimensions[destination] {
                    return None;
                }
            }
        }
        for linear in ZERO..output.len {
            let mut index = [ZERO; R];
            let mut remainder = linear;
            for source in (ZERO..self.rank).rev() {
                if source != axis {
                    index[source] = remainder % self.dimensions[source];
                    remainder /= self.dimensions[source];
                }
            }
            let mut value = identity;
            for coordinate in ZERO..self.dimensions[axis] {
                index[axis] = coordinate;
                value = fold(value, self.get(&index[..self.rank])?);
            }
            *output.get_linear_mut(linear)? = value;
        }
        Some(())
    }

    /// Borrows a contiguous tensor with a new checked shape.
    #[inline]
    pub fn reshape<const Q: usize, O: Shape<Q>>(
        &self,
        dimensions: &[usize],
    ) -> Option<Tensor<Q, T, &[T], O>> {
        if self.is_empty() {
            return Tensor::new(self.as_slice(), dimensions);
        }
        let mut stride = ONE;
        for axis in (ZERO..self.rank).rev() {
            if self.len != ZERO
                && self.dimensions[axis] > ONE
                && self.strides[axis] != stride
            {
                return None;
            }
            stride = stride.checked_mul(self.dimensions[axis])?;
        }
        Tensor::new(self.as_slice(), dimensions)
    }

    /// Elementwise binary work, with singleton-axis broadcasting on the RHS.
    /// The output must have the left-hand shape. Rank is right-aligned.
    #[inline]
    pub fn zip_into<U, V, C, D, O, P, F>(
        &self,
        right: &Tensor<R, U, C, O>,
        output: &mut Tensor<R, V, D, P>,
        mut f: F,
    ) -> Option<()>
    where
        C: AsRef<[U]>,
        D: AsRef<[V]> + AsMut<[V]>,
        O: Shape<R>,
        P: Shape<R>,
        F: FnMut(&T, &U) -> V,
    {
        if self.dimensions() != output.dimensions() || right.rank > self.rank {
            return None;
        }
        if self.dimensions() == right.dimensions() {
            cfg_select! {
                target_abi = "polyasm" => {
                    let lanes = super::consts::ZIP_LANES;
                    if self.len < 2 * lanes
                        && self.strides == output.strides
                        && right.strides == output.strides
                    {
                        if self.len == ZERO {
                            return Some(());
                        }
                        let a = self.as_slice().get(..self.len)?;
                        let b = right.as_slice().get(..self.len)?;
                        let c = output.storage.as_mut().get_mut(..self.len)?;
                        zip_short(a, b, c, &mut f);
                        return Some(());
                    }
                }
                _ => {}
            }
            for index in ZERO..self.len {
                *output.get_linear_mut(index)? =
                    f(self.get_linear(index)?, right.get_linear(index)?);
            }
            return Some(());
        }
        let shift = self.rank - right.rank;
        for axis in ZERO..right.rank {
            if right.dimensions[axis] != ONE
                && right.dimensions[axis] != self.dimensions[axis + shift]
            {
                return None;
            }
        }
        for linear in ZERO..self.len {
            let mut remainder = linear;
            let mut offset = ZERO;
            for axis in (ZERO..self.rank).rev() {
                let coordinate = remainder % self.dimensions[axis];
                remainder /= self.dimensions[axis];
                if axis >= shift && right.dimensions[axis - shift] != ONE {
                    offset += coordinate * right.strides[axis - shift];
                }
            }
            *output.get_linear_mut(linear)? =
                f(self.get_linear(linear)?, right.as_slice().get(offset)?);
        }
        Some(())
    }
}

/// Writes `f` of each pair of `a` and `b` into `c` for a short zip of
/// [`Tensor::zip_into`] on PolyASM: `ZIP_LANES` pairs in one fixed-count step,
/// then half as many, each step once at most for the fewer than
/// 2 x `ZIP_LANES` pairs it takes, then one at a time.
#[cfg(target_abi = "polyasm")]
#[inline(always)]
fn zip_short<T, U, V>(
    a: &[T],
    b: &[U],
    c: &mut [V],
    f: &mut impl FnMut(&T, &U) -> V,
) {
    let (whole, a) = a.as_chunks::<{ super::consts::ZIP_LANES }>();
    let (pairs, b) = b.as_chunks::<{ super::consts::ZIP_LANES }>();
    let (lanes, c) = c.as_chunks_mut::<{ super::consts::ZIP_LANES }>();
    if let ([x], [y], [z]) = (whole, pairs, lanes) {
        *z = core::array::from_fn(|at| f(&x[at], &y[at]));
    }
    let (whole, a) = a.as_chunks::<{ super::consts::ZIP_LANES / 2 }>();
    let (pairs, b) = b.as_chunks::<{ super::consts::ZIP_LANES / 2 }>();
    let (lanes, c) = c.as_chunks_mut::<{ super::consts::ZIP_LANES / 2 }>();
    if let ([x], [y], [z]) = (whole, pairs, lanes) {
        *z = core::array::from_fn(|at| f(&x[at], &y[at]));
    }
    for ((x, y), z) in a.iter().zip(b).zip(c) {
        *z = f(x, y);
    }
}

impl<const R: usize, T, B: AsRef<[T]> + AsMut<[T]>, S: Shape<R>>
    Tensor<R, T, B, S>
{
    #[inline]
    pub fn get_mut(&mut self, index: &[usize]) -> Option<&mut T> {
        let offset = self.offset(index)?;
        self.storage.as_mut().get_mut(offset)
    }

    #[inline]
    pub fn get_linear_mut(&mut self, index: usize) -> Option<&mut T> {
        let offset = self.linear_offset(index)?;
        self.storage.as_mut().get_mut(offset)
    }
}

/// Const-tiled matrix multiplication with an explicit accumulator identity.
///
/// `multiply` supports mixed precision and caller-selected integer overflow
/// semantics. The reduction order is stable across tile sizes. No allocation,
/// atomics, native SIMD, system calls, or floating-point intrinsics are needed.
/// Invalid shapes and a zero tile are rejected before output mutation.
#[inline]
pub fn matmul<const TILE: usize, T, U, V, A, B, C, S, O, P, F, G>(
    left: &Tensor<MATRIX_RANK, T, A, S>,
    right: &Tensor<MATRIX_RANK, U, B, O>,
    output: &mut Tensor<MATRIX_RANK, V, C, P>,
    identity: V,
    mut multiply: F,
    mut add: G,
) -> Option<()>
where
    A: AsRef<[T]>,
    B: AsRef<[U]>,
    C: AsRef<[V]> + AsMut<[V]>,
    S: Shape<MATRIX_RANK>,
    O: Shape<MATRIX_RANK>,
    P: Shape<MATRIX_RANK>,
    V: Copy,
    F: FnMut(&T, &U) -> V,
    G: FnMut(V, V) -> V,
{
    if TILE == ZERO
        || left.rank != MATRIX_RANK
        || right.rank != MATRIX_RANK
        || output.rank != MATRIX_RANK
    {
        return None;
    }
    let m = left.dimensions[ZERO];
    let k = left.dimensions[ONE];
    let n = right.dimensions[ONE];
    if right.dimensions[ZERO] != k || output.dimensions() != [m, n] {
        return None;
    }
    let left_strides = left.strides;
    let right_strides = right.strides;
    let output_strides = output.strides;
    let left = left.as_slice();
    let right = right.as_slice();
    let output = output.storage.as_mut();
    for row_start in (ZERO..m).step_by(TILE) {
        let rows = (m - row_start).min(TILE);
        for column_start in (ZERO..n).step_by(TILE) {
            let columns = (n - column_start).min(TILE);
            let mut tile = [[identity; TILE]; TILE];
            for inner_start in (ZERO..k).step_by(TILE) {
                for inner in
                    inner_start..inner_start.saturating_add(TILE).min(k)
                {
                    for (row, values) in tile.iter_mut().take(rows).enumerate()
                    {
                        let lhs = left.get(
                            (row_start + row) * left_strides[ZERO]
                                + inner * left_strides[ONE],
                        )?;
                        for (column, value) in
                            values.iter_mut().take(columns).enumerate()
                        {
                            *value = add(
                                *value,
                                multiply(
                                    lhs,
                                    right.get(
                                        inner * right_strides[ZERO]
                                            + (column_start + column)
                                                * right_strides[ONE],
                                    )?,
                                ),
                            );
                        }
                    }
                }
            }
            for (row, values) in tile.iter().take(rows).enumerate() {
                for (column, &value) in values.iter().take(columns).enumerate()
                {
                    *output.get_mut(
                        (row_start + row) * output_strides[ZERO]
                            + (column_start + column) * output_strides[ONE],
                    )? = value;
                }
            }
        }
    }
    Some(())
}

/// Dot product with no implicit zero: an empty product returns `initial`.
#[inline]
pub fn dot<const R: usize, T, A, B, S, O>(
    left: &Tensor<R, T, A, S>,
    right: &Tensor<R, T, B, O>,
    initial: Option<T>,
) -> Option<T>
where
    T: Copy + Add<Output = T> + Mul<Output = T>,
    A: AsRef<[T]>,
    B: AsRef<[T]>,
    S: Shape<R>,
    O: Shape<R>,
{
    if left.dimensions() != right.dimensions() {
        return None;
    }
    let mut result = initial;
    for index in ZERO..left.len {
        let product = *left.get_linear(index)? * *right.get_linear(index)?;
        result = Some(match result {
            Some(value) => value + product,
            None => product,
        });
    }
    result
}

/// Carries the dot product of one element type of the matrix extension set
/// as [`dot`] carries it. On PolyASM, two contiguous operands go to the dot
/// product of the matrix extension set, whose sum joins `initial`.
#[inline]
pub fn product<const R: usize, T, A, B, S, O>(
    left: &Tensor<R, T, A, S>,
    right: &Tensor<R, T, B, O>,
    initial: Option<T>,
) -> Option<T>
where
    T: Product,
    A: AsRef<[T]>,
    B: AsRef<[T]>,
    S: Shape<R>,
    O: Shape<R>,
{
    cfg_select! {
        all(not(feature = "polyasm-portable-math"), target_abi = "polyasm") => {
            let flat = [left.len];
            if left.len != ZERO
                && left.dimensions() == right.dimensions()
                && let Some(a) = left.reshape::<R, Dynamic<R>>(&flat)
                && let Some(b) = right.reshape::<R, Dynamic<R>>(&flat)
            {
                let sum = T::dot(a.as_slice(), b.as_slice());
                return Some(initial.map_or(sum, |value| value + sum));
            }
        }
        _ => {}
    }
    dot(left, right, initial)
}

/// Carries the sum of the elements of one element type of the matrix
/// extension set as [`Tensor::fold`] carries it with `+`. On PolyASM, the
/// storage of a nonempty tensor, which holds each of its elements once, goes
/// to the sum of the matrix extension set, whose sum joins `initial`.
#[inline]
pub fn sum<const R: usize, T, B, S>(
    tensor: &Tensor<R, T, B, S>,
    initial: Option<T>,
) -> Option<T>
where
    T: Product,
    B: AsRef<[T]>,
    S: Shape<R>,
{
    cfg_select! {
        all(not(feature = "polyasm-portable-math"), target_abi = "polyasm") => {
            if tensor.len != ZERO {
                let sum = T::sum(tensor.as_slice());
                return Some(initial.map_or(sum, |value| value + sum));
            }
        }
        _ => {}
    }
    tensor.fold(initial, T::add)
}
