//! Tiles of a region's operations on a target.
//!
//! A sum of products whose two factors are BF16 rows contiguous along the
//! reduction, every other loop read by one factor (rows, channels) or by
//! both (batch), tiles on the tensor unit: rows M, channels N, reduction K
//! and the batch points. Every other operation runs element by element on
//! the task core. The calibrated cost model of the target prices both: the
//! tensor unit by its matrix fits over (M, N, K), the task core by the
//! element count. Which walk the tensor unit takes and the order its sums
//! accumulate in belong to the lowering of the matrix body.

use std::collections::BTreeSet;

use crate::target::cost::{CostModel, Op as Priced};

use crate::schedule::{
    read::{Ex, Read, X},
    tensor::{Class, Op, Scalar},
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unit {
    TensorUnit,
    TaskCore,
}

/// The matrix shape of one sum of products: run-time trips at `extent`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matrix {
    pub rows: u64,
    pub channels: u64,
    pub columns: u64,
    pub batch: u64,
    /// The rows are a run-time extent.
    pub runtime_rows: bool,
}

#[derive(Clone, Debug)]
pub struct Tile {
    pub at: u32,
    pub unit: Unit,
    pub matrix: Option<Matrix>,
    /// Points of the domain (products for a sum of products).
    pub work: f64,
    pub estimate: Option<f64>,
}

fn trip_value(read: &Read, trip: Option<X>, extent: u64) -> (u64, bool) {
    match trip.map(|trip| read.node(trip).clone()) {
        Some(Ex::Const(value)) => (u64::try_from(value).unwrap_or(1), false),
        _ => (extent, true),
    }
}

/// The matrix shape of `op` where it tiles on the tensor unit.
pub fn matrix(read: &Read, op: &Op, extent: u64) -> Option<Matrix> {
    let Class::Products(products) = &op.class else {
        return None;
    };
    if products.left.scalar != Scalar::Bf16
        || products.right.scalar != Scalar::Bf16
    {
        return None;
    }
    let left = products.left.access.affine.as_ref()?;
    let right = products.right.access.affine.as_ref()?;
    let k = products.looped;
    if left.strides.get(&k) != Some(&2) || right.strides.get(&k) != Some(&2) {
        return None;
    }
    let (columns, runtime_columns) =
        trip_value(read, read.looped(k)?.trip, extent);
    if runtime_columns {
        return None;
    }
    let (mut rows, mut channels, mut batch, mut runtime_rows) =
        (1, 1, 1, false);
    let domain: BTreeSet<u32> =
        op.domain.iter().map(|dim| dim.looped).collect();
    if left
        .strides
        .keys()
        .chain(right.strides.keys())
        .any(|looped| *looped != k && !domain.contains(looped))
    {
        return None;
    }
    for dim in &op.domain {
        let (trip, runtime) = trip_value(read, dim.trip, extent);
        match (
            left.strides.contains_key(&dim.looped),
            right.strides.contains_key(&dim.looped),
        ) {
            (true, false) => {
                rows *= trip;
                runtime_rows |= runtime;
            }
            (false, true) => {
                if runtime {
                    return None;
                }
                channels *= trip;
            }
            (true, true) => batch *= trip,
            (false, false) => return None,
        }
    }
    Some(Matrix {
        rows,
        channels,
        columns,
        batch,
        runtime_rows,
    })
}

/// The tile of `op` with run-time extents at `extent`.
pub fn tile(
    read: &Read,
    op: &Op,
    extent: u64,
    cost: Option<&CostModel>,
) -> Tile {
    let points: f64 = op
        .domain
        .iter()
        .map(|dim| trip_value(read, dim.trip, extent).0 as f64)
        .product();
    match matrix(read, op, extent) {
        Some(shape) => {
            let work =
                (shape.batch * shape.rows * shape.channels * shape.columns)
                    as f64;
            let priced = Priced {
                class: String::from("matrix"),
                dtype: String::from("bf16"),
                shape: vec![shape.rows, shape.channels, shape.columns],
                work: work / shape.batch as f64,
                bytes: 2.0
                    * ((shape.rows + shape.channels) * shape.columns) as f64
                    + 4.0 * (shape.rows * shape.channels) as f64,
            };
            let estimate = cost
                .and_then(|cost| cost.estimate(&priced))
                .map(|seconds| seconds * shape.batch as f64);
            Tile {
                at: op.at,
                unit: Unit::TensorUnit,
                matrix: Some(shape),
                work,
                estimate,
            }
        }
        None => {
            let work = match &op.class {
                Class::Products(products) => {
                    points
                        * trip_value(
                            read,
                            read.looped(products.looped)
                                .and_then(|looped| looped.trip),
                            extent,
                        )
                        .0 as f64
                }
                _ => points,
            };
            Tile {
                at: op.at,
                unit: Unit::TaskCore,
                matrix: None,
                work,
                estimate: None,
            }
        }
    }
}
