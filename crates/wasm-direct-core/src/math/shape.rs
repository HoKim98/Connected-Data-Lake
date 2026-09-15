use core::marker::PhantomData;

use super::consts::{ONE, ZERO};

/// A shape constraint. `None` denotes a runtime value, including zero.
pub trait Shape<const R: usize> {
    const RANK: Option<usize>;

    fn axis(index: usize) -> Option<usize>;

    #[inline]
    fn matches(dimensions: &[usize]) -> bool {
        dimensions.len() <= R
            && Self::RANK.is_none_or(|rank| rank == dimensions.len())
            && dimensions.iter().enumerate().all(|(axis, &value)| {
                Self::axis(axis).is_none_or(|expected| expected == value)
            })
    }
}

/// Runtime dimensions, with a compile-time rank.
#[derive(Clone, Copy, Debug)]
pub struct Dynamic<const R: usize>;

impl<const R: usize> Shape<R> for Dynamic<R> {
    const RANK: Option<usize> = Some(R);

    #[inline]
    fn axis(_: usize) -> Option<usize> {
        None
    }
}

/// Runtime rank and dimensions, bounded by the tensor's const rank capacity.
#[derive(Clone, Copy, Debug)]
pub struct Bounded;

impl<const R: usize> Shape<R> for Bounded {
    const RANK: Option<usize> = None;

    #[inline]
    fn axis(_: usize) -> Option<usize> {
        None
    }
}

/// The end of an axis list; also the shape of a scalar.
#[derive(Clone, Copy, Debug)]
pub struct Scalar;

/// One static (`Some(N)`) or dynamic (`None`) axis followed by more axes.
#[derive(Clone, Copy, Debug)]
pub struct Axis<N, Tail = Scalar>(PhantomData<(N, Tail)>);

/// Recursive axis lists avoid a fixed upper limit on static tensor rank.
pub trait Axes {
    const LEN: usize;

    fn axis(index: usize) -> Option<usize>;
}

impl Axes for Scalar {
    const LEN: usize = ZERO;

    #[inline]
    fn axis(_: usize) -> Option<usize> {
        None
    }
}

impl<N: Dimension, Tail: Axes> Axes for Axis<N, Tail> {
    const LEN: usize = ONE + Tail::LEN;

    #[inline]
    fn axis(index: usize) -> Option<usize> {
        if index == ZERO {
            N::VALUE
        } else {
            Tail::axis(index - ONE)
        }
    }
}

impl<const R: usize, S: Axes> Shape<R> for S {
    const RANK: Option<usize> = Some(S::LEN);

    #[inline]
    fn axis(index: usize) -> Option<usize> {
        S::axis(index)
    }
}

/// Equal-length axes of any const rank, including cubes and hypercubes.
#[derive(Clone, Copy, Debug)]
pub struct Hypercube<N>(PhantomData<N>);

impl<const R: usize, N: Dimension> Shape<R> for Hypercube<N> {
    const RANK: Option<usize> = Some(R);

    #[inline]
    fn axis(_: usize) -> Option<usize> {
        N::VALUE
    }

    #[inline]
    fn matches(dimensions: &[usize]) -> bool {
        dimensions.len() == R
            && dimensions.iter().all(|&value| {
                N::VALUE.or_else(|| dimensions.first().copied()) == Some(value)
            })
    }
}

/// A matrix with independently static or dynamic dimensions.
pub type Matrix<M, N> = Axis<M, Axis<N>>;

/// A dimension represented by an optional compile-time extent.
pub trait Dimension {
    const VALUE: Option<usize>;
}

/// A statically known extent. Zero is an ordinary empty dimension.
#[derive(Clone, Copy, Debug)]
pub struct Static<const N: usize>;

impl<const N: usize> Dimension for Static<N> {
    const VALUE: Option<usize> = Some(N);
}

/// A runtime extent; absence is represented by `Option`, never a sentinel.
#[derive(Clone, Copy, Debug)]
pub struct Runtime;

impl Dimension for Runtime {
    const VALUE: Option<usize> = super::consts::DYNAMIC;
}
