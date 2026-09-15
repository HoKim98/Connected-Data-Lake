use super::{
    consts::{ONE, ZERO},
    shape::Shape,
    tensor::Tensor,
};

/// Contracts `K` paired axes. Rank capacities and element/storage types remain
/// generic; no scratch allocator or architecture-specific operation is used.
#[derive(Clone, Copy, Debug)]
pub struct Contract<const K: usize>;

impl<const K: usize> Contract<K> {
    /// Output axes are the uncontracted left axes, then uncontracted right
    /// axes, in original order. `K = 0` computes an outer product. A fully
    /// contracted result is rank zero. Empty reductions write `identity`.
    ///
    /// Checks all shapes, repeated axes, and cardinality overflow before
    /// writing any output. `Matmul` provides the tiled two-dimensional path.
    #[inline]
    pub fn apply<
        const L: usize,
        const R: usize,
        const Q: usize,
        T,
        U,
        V,
        A,
        B,
        C,
        S,
        O,
        P,
        F,
        G,
    >(
        left: &Tensor<L, T, A, S>,
        right: &Tensor<R, U, B, O>,
        output: &mut Tensor<Q, V, C, P>,
        axes: [(usize, usize); K],
        identity: V,
        mut multiply: F,
        mut add: G,
    ) -> Option<()>
    where
        A: AsRef<[T]>,
        B: AsRef<[U]>,
        C: AsRef<[V]> + AsMut<[V]>,
        S: Shape<L>,
        O: Shape<R>,
        P: Shape<Q>,
        V: Copy,
        F: FnMut(&T, &U) -> V,
        G: FnMut(V, V) -> V,
    {
        let mut left_used = [false; L];
        let mut right_used = [false; R];
        let mut dimensions = [ONE; K];
        for (index, &(a, b)) in axes.iter().enumerate() {
            if a >= left.rank()
                || b >= right.rank()
                || left_used[a]
                || right_used[b]
            {
                return None;
            }
            let dimension = left.dimensions()[a];
            if dimension != right.dimensions()[b] {
                return None;
            }
            dimensions[index] = dimension;
            left_used[a] = true;
            right_used[b] = true;
        }
        let mut destination = ZERO;
        for (&dimension, &used) in left
            .dimensions()
            .iter()
            .zip(&left_used)
            .chain(right.dimensions().iter().zip(&right_used))
        {
            if !used {
                if output.dimensions().get(destination) != Some(&dimension) {
                    return None;
                }
                destination += ONE;
            }
        }
        if destination != output.rank() {
            return None;
        }
        let mut reduction = ONE;
        if dimensions.contains(&ZERO) {
            reduction = ZERO;
        } else {
            for dimension in dimensions {
                reduction = reduction.checked_mul(dimension)?;
            }
        }
        for linear in ZERO..output.len() {
            let mut lhs = [ZERO; L];
            let mut rhs = [ZERO; R];
            let mut remainder = linear;
            for axis in (ZERO..right.rank()).rev() {
                if !right_used[axis] {
                    rhs[axis] = remainder % right.dimensions()[axis];
                    remainder /= right.dimensions()[axis];
                }
            }
            for axis in (ZERO..left.rank()).rev() {
                if !left_used[axis] {
                    lhs[axis] = remainder % left.dimensions()[axis];
                    remainder /= left.dimensions()[axis];
                }
            }
            let mut value = identity;
            for contracted in ZERO..reduction {
                let mut remainder = contracted;
                for index in (ZERO..K).rev() {
                    let coordinate = remainder % dimensions[index];
                    remainder /= dimensions[index];
                    lhs[axes[index].0] = coordinate;
                    rhs[axes[index].1] = coordinate;
                }
                value = add(
                    value,
                    multiply(
                        left.get(&lhs[..left.rank()])?,
                        right.get(&rhs[..right.rank()])?,
                    ),
                );
            }
            *output.get_linear_mut(linear)? = value;
        }
        Some(())
    }
}
