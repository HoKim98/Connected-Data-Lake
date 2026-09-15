//! Storage specialization for tensor-owned layout invariants.
//!
//! Only the tensor constructor can create array and mutable storage tensors;
//! permutation always returns an immutable slice. Their logical linear index
//! is therefore their storage offset. An immutable slice or a user-defined
//! buffer may belong to a permuted view and takes the general stride path.

pub(super) trait Layout<T>: AsRef<[T]> {
    const CONTIGUOUS: bool;
}

impl<T, B: AsRef<[T]>> Layout<T> for B {
    default const CONTIGUOUS: bool = false;
}

impl<T, const N: usize> Layout<T> for [T; N] {
    const CONTIGUOUS: bool = true;
}

impl<T, const N: usize> Layout<T> for &[T; N] {
    const CONTIGUOUS: bool = true;
}

impl<T, const N: usize> Layout<T> for &mut [T; N] {
    const CONTIGUOUS: bool = true;
}

impl<T> Layout<T> for &mut [T] {
    const CONTIGUOUS: bool = true;
}
