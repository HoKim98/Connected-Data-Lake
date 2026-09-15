//! Independent oracles and boundary tests; no dependency or allocator in math.
#![feature(specialization)]
#![expect(
    incomplete_features,
    reason = "tensor storage uses nightly specialization"
)]
#[path = "../../../../crates/wasm-direct-core/src/math/mod.rs"]
pub mod math;

use math::{
    element::Value,
    shape::{Axis, Bounded, Hypercube, Matrix, Runtime, Scalar, Static},
    tensor::{Tensor, dot, matmul},
};

#[test]
fn shapes_and_missing_values() {
    type Mixed = Matrix<Static<2>, Runtime>;
    assert!(Tensor::<2, _, _, Mixed>::new([1; 6], &[2, 3]).is_some());
    assert!(Tensor::<2, _, _, Mixed>::new([1; 6], &[3, 2]).is_none());
    assert!(Tensor::<2, _, _, Mixed>::new([1; 5], &[2, 3]).is_none());
    let scalar = Tensor::<0, _, _, Scalar>::new([Some(7)], &[]).unwrap();
    assert_eq!(scalar.get(&[]), Some(&Some(7)));
    let null = Tensor::<1, Option<u32>, _, Axis<Static<1>>>::new([None], &[1])
        .unwrap();
    assert_eq!(null.get(&[0]), Some(&None));
    assert_eq!(null.get(&[1]), None);
    let bounded = Tensor::<5, _, _, Bounded>::new([1; 6], &[2, 3]).unwrap();
    assert_eq!(bounded.rank(), 2);
    assert!(Tensor::<1, _, _, Bounded>::new([1; 6], &[2, 3]).is_none());
    assert!(
        Tensor::<3, _, _, Hypercube<Static<2>>>::new([1; 8], &[2; 3]).is_some()
    );
    assert!(
        Tensor::<4, _, _, Hypercube<Static<2>>>::new([1; 16], &[2; 4])
            .is_some()
    );
}

#[test]
fn empty_and_overflow() {
    let empty =
        Tensor::<3, u32, _>::new([], &[usize::MAX, 0, usize::MAX]).unwrap();
    assert!(empty.is_empty());
    assert_eq!(empty.get(&[0, 0, 0]), None);
    assert_eq!(empty.get_linear(0), None);
    assert_eq!(empty.fold(None, |a, b| a + b), None);
    assert_eq!(empty.fold(Some(42), |a, b| a + b), Some(42));
    assert!(Tensor::<2, u32, _>::new([], &[usize::MAX, 2]).is_none());
    let empty =
        Tensor::<3, u32, _>::new([], &[0, usize::MAX, usize::MAX]).unwrap();
    assert!(empty.reshape::<1, Axis<Static<0>>>(&[0]).is_some());
}

#[test]
fn permutations_and_reshape() {
    let tensor = Tensor::<3, _, _>::new(
        core::array::from_fn::<_, 24, _>(|i| i),
        &[2, 3, 4],
    )
    .unwrap();
    for axes in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let view = tensor.permute(&axes).unwrap();
        for a in 0..2 {
            for b in 0..3 {
                for c in 0..4 {
                    let index = [a, b, c];
                    assert_eq!(
                        view.get(&[
                            index[axes[0]],
                            index[axes[1]],
                            index[axes[2]]
                        ]),
                        Some(&(a * 12 + b * 4 + c))
                    );
                }
            }
        }
        assert_eq!(view.fold(None, |a, b| a + b), Some((0..24).sum()));
    }
    assert!(tensor.permute(&[0, 0, 2]).is_none());
    assert!(tensor.permute(&[0, 1, 3]).is_none());
    assert!(
        tensor
            .reshape::<2, Matrix<Static<6>, Static<4>>>(&[6, 4])
            .is_some()
    );
    assert!(
        tensor
            .permute(&[2, 1, 0])
            .unwrap()
            .reshape::<1, Axis<Static<24>>>(&[24])
            .is_none()
    );
}

#[test]
fn broadcasting_and_transactional_shape_errors() {
    let left = Tensor::<2, _, _>::new([1, 2, 3, 4, 5, 6], &[2, 3]).unwrap();
    let right = Tensor::<2, _, _, Bounded>::new([10, 20, 30], &[3]).unwrap();
    let mut output = Tensor::<2, _, _>::new([0; 6], &[2, 3]).unwrap();
    left.zip_into(&right, &mut output, |a, b| a + b).unwrap();
    assert_eq!(output.as_slice(), &[11, 22, 33, 14, 25, 36]);
    let bad = Tensor::<2, _, _>::new([0; 4], &[2, 2]).unwrap();
    assert_eq!(left.zip_into(&bad, &mut output, |a, b| a + b), None);
    assert_eq!(output.as_slice(), &[11, 22, 33, 14, 25, 36]);
    let scalar = Tensor::<2, _, _, Bounded>::new([2], &[]).unwrap();
    left.zip_into(&scalar, &mut output, |a, b| a * b).unwrap();
    assert_eq!(output.as_slice(), &[2, 4, 6, 8, 10, 12]);
}

fn matrix_oracle<const TILE: usize>() {
    for m in 0..6 {
        for k in 0..6 {
            for n in 0..6 {
                let a: Vec<i64> =
                    (0..m * k).map(|i| i64::try_from(i).unwrap() - 7).collect();
                let b: Vec<i64> =
                    (0..k * n).map(|i| 3 - i64::try_from(i).unwrap()).collect();
                let mut c = vec![999; m * n];
                let left =
                    Tensor::<2, _, _>::new(a.as_slice(), &[m, k]).unwrap();
                let right =
                    Tensor::<2, _, _>::new(b.as_slice(), &[k, n]).unwrap();
                let mut output =
                    Tensor::<2, _, _>::new(c.as_mut_slice(), &[m, n]).unwrap();
                matmul::<TILE, _, _, _, _, _, _, _, _, _, _, _>(
                    &left,
                    &right,
                    &mut output,
                    0,
                    |a, b| a * b,
                    |a, b| a + b,
                )
                .unwrap();
                for i in 0..m {
                    for j in 0..n {
                        assert_eq!(
                            c[i * n + j],
                            (0..k)
                                .map(|p| a[i * k + p] * b[p * n + j])
                                .sum::<i64>(),
                            "{m} {k} {n} tile {TILE}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn tiled_matrices_match_independent_oracle() {
    matrix_oracle::<1>();
    matrix_oracle::<2>();
    matrix_oracle::<4>();
    matrix_oracle::<7>();
}

#[test]
fn strided_mixed_precision_and_zero_tile() {
    let left = Tensor::<2, _, _>::new([1i16, 2, 3, 4, 5, 6], &[3, 2]).unwrap();
    let left = left.permute(&[1, 0]).unwrap();
    let right = Tensor::<2, _, _>::new([2u8; 6], &[3, 2]).unwrap();
    let mut out = Tensor::<2, _, _>::new([99i64; 4], &[2, 2]).unwrap();
    assert!(
        matmul::<0, _, _, _, _, _, _, _, _, _, _, _>(
            &left,
            &right,
            &mut out,
            0,
            |a, b| i64::from(*a) * i64::from(*b),
            |a, b| a + b
        )
        .is_none()
    );
    assert_eq!(out.as_slice(), &[99; 4]);
    matmul::<2, _, _, _, _, _, _, _, _, _, _, _>(
        &left,
        &right,
        &mut out,
        0,
        |a, b| i64::from(*a) * i64::from(*b),
        |a, b| a + b,
    )
    .unwrap();
    assert_eq!(out.as_slice(), &[18, 18, 24, 24]);
}

#[test]
fn explicit_runtime_dtype_and_dot() {
    let tensor =
        Tensor::<1, _, _>::new([Value::I64(2), Value::I64(4)], &[2]).unwrap();
    let mut output = Tensor::<1, _, _>::new([None; 2], &[2]).unwrap();
    tensor
        .map_into(&mut output, |value| value.checked_mul(Value::I64(3)))
        .unwrap();
    assert_eq!(
        output.as_slice(),
        &[Some(Value::I64(6)), Some(Value::I64(12))]
    );
    assert_eq!(Value::I64(2).checked_add(Value::F32(2.0)), None);
    assert_eq!(Value::U64(u64::MAX).checked_add(Value::U64(1)), None);
    let a = Tensor::<1, _, _>::new([1.0, 2.0, 3.0], &[3]).unwrap();
    assert_eq!(dot(&a, &a, None), Some(14.0));
}

#[test]
fn dynamic_hypercube_and_axis_reduction() {
    assert!(
        Tensor::<2, _, _, Hypercube<Runtime>>::new([0; 6], &[2, 3]).is_none()
    );
    assert!(
        Tensor::<2, _, _, Hypercube<Runtime>>::new([0; 9], &[3, 3]).is_some()
    );
    let tensor = Tensor::<3, _, _>::new(
        core::array::from_fn::<_, 24, _>(|i| i),
        &[2, 3, 4],
    )
    .unwrap();
    for axis in 0..3 {
        let dimensions: Vec<_> = tensor
            .dimensions()
            .iter()
            .enumerate()
            .filter_map(|(i, &n)| (i != axis).then_some(n))
            .collect();
        let mut values = vec![0; dimensions.iter().product()];
        let mut output =
            Tensor::<2, _, _>::new(values.as_mut_slice(), &dimensions).unwrap();
        tensor
            .reduce_into(axis, &mut output, 0, |a, b| a + b)
            .unwrap();
        for a in 0..dimensions[0] {
            for b in 0..dimensions[1] {
                let expected: usize = (0..tensor.dimensions()[axis])
                    .map(|k| {
                        let index = match axis {
                            0 => [k, a, b],
                            1 => [a, k, b],
                            _ => [a, b, k],
                        };
                        index[0] * 12 + index[1] * 4 + index[2]
                    })
                    .sum();
                assert_eq!(output.get(&[a, b]), Some(&expected));
            }
        }
    }
    let empty = Tensor::<2, u32, _>::new([], &[2, 0]).unwrap();
    let mut output = Tensor::<1, _, _>::new([99; 2], &[2]).unwrap();
    empty.reduce_into(1, &mut output, 7, |a, b| a + b).unwrap();
    assert_eq!(output.as_slice(), &[7, 7]);
}

#[test]
fn contraction_outer_full_and_paired_axes() {
    use math::contract::Contract;
    let left = Tensor::<2, _, _>::new([1, 2, 3, 4, 5, 6], &[2, 3]).unwrap();
    let right = Tensor::<2, _, _>::new([2, 4, 6, 8, 10, 12], &[3, 2]).unwrap();
    let mut output = Tensor::<2, _, _>::new([0; 4], &[2, 2]).unwrap();
    Contract::<1>::apply(
        &left,
        &right,
        &mut output,
        [(1, 0)],
        0,
        |a, b| a * b,
        |a, b| a + b,
    )
    .unwrap();
    assert_eq!(output.as_slice(), &[44, 56, 98, 128]);
    let mut scalar = Tensor::<0, _, _, Scalar>::new([0], &[]).unwrap();
    Contract::<2>::apply(
        &left,
        &left,
        &mut scalar,
        [(1, 1), (0, 0)],
        0,
        |a, b| a * b,
        |a, b| a + b,
    )
    .unwrap();
    assert_eq!(scalar.as_slice(), &[91]);
    assert!(
        Contract::<2>::apply(
            &left,
            &left,
            &mut scalar,
            [(0, 0), (0, 0)],
            0,
            |a, b| a * b,
            |a, b| a + b
        )
        .is_none()
    );
    assert_eq!(scalar.as_slice(), &[91]);
    let a = Tensor::<1, _, _>::new([2, 3], &[2]).unwrap();
    let b = Tensor::<1, _, _>::new([5, 7, 11], &[3]).unwrap();
    let mut outer = Tensor::<2, _, _>::new([0; 6], &[2, 3]).unwrap();
    Contract::<0>::apply(&a, &b, &mut outer, [], 0, |a, b| a * b, |a, b| a + b)
        .unwrap();
    assert_eq!(outer.as_slice(), &[10, 14, 22, 15, 21, 33]);
}

#[test]
fn specialized_storage_and_general_views_agree() {
    struct Custom([i32; 6]);
    impl AsRef<[i32]> for Custom {
        fn as_ref(&self) -> &[i32] {
            &self.0
        }
    }
    let values = [1, 2, 3, 4, 5, 6];
    let array = Tensor::<2, _, _>::new(values, &[2, 3]).unwrap();
    let borrowed_array = Tensor::<2, _, _>::new(&values, &[2, 3]).unwrap();
    let custom = Tensor::<2, _, _>::new(Custom(values), &[2, 3]).unwrap();
    let mut mutable = values;
    let mut borrowed_slice =
        Tensor::<2, _, _>::new(&mut mutable[..], &[2, 3]).unwrap();
    for i in 0..=values.len() {
        assert_eq!(array.get_linear(i), custom.get_linear(i));
        assert_eq!(array.get_linear(i), borrowed_array.get_linear(i));
        assert_eq!(array.get_linear(i), borrowed_slice.get_linear(i));
    }
    let permuted = array.permute(&[1, 0]).unwrap();
    assert_eq!(
        (0..6)
            .map(|i| *permuted.get_linear(i).unwrap())
            .collect::<Vec<_>>(),
        [1, 4, 2, 5, 3, 6]
    );
    *borrowed_slice.get_linear_mut(4).unwrap() = 99;
    assert_eq!(mutable[4], 99);
}

#[test]
fn typed_matrix_shape_algebra() {
    use math::tensor::Matmul;
    let left =
        Tensor::<2, _, _, Matrix<Static<2>, Static<3>>>::new([1u8; 6], &[2, 3])
            .unwrap();
    let right = Tensor::<2, _, _, Matrix<Static<3>, Static<4>>>::new(
        [2u8; 12],
        &[3, 4],
    )
    .unwrap();
    let mut output = Tensor::<2, _, _, Matrix<Static<2>, Static<4>>>::new(
        [0u32; 8],
        &[2, 4],
    )
    .unwrap();
    Matmul::<2>::typed(
        &left,
        &right,
        &mut output,
        0,
        |a, b| u32::from(*a) * u32::from(*b),
        |a, b| a + b,
    )
    .unwrap();
    assert_eq!(output.as_slice(), &[6; 8]);
}

#[test]
fn borrowed_clone_does_not_require_clone_elements() {
    struct Element(u32);
    let values = [Element(7)];
    let original = Tensor::<0, _, _, Scalar>::new(&values, &[]).unwrap();
    let clone = original.clone();
    assert_eq!(clone.get(&[]).unwrap().0, 7);
}
