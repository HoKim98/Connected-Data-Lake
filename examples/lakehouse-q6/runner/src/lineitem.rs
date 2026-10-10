//! The five-row TPC-H Q6 `lineitem` sample the runner reads when no input
//! is named.

use wasm_direct_core::result::Result;
use wasm_direct_fs::{Values, encode_rows, store::Store};

use crate::consts::lineitem::{PRECISION, SCALE};

/// Answers one decimal column at the Q6 precision and scale.
fn decimal(values: Vec<i64>) -> Values {
    Values::Decimal {
        values,
        scale: SCALE,
        precision: PRECISION,
    }
}

/// Writes the sample as one Parquet file `name` of `store`.
pub(crate) fn write(store: &Store, name: &str) -> Result<()> {
    let bytes = encode_rows(&[
        (
            "l_quantity",
            decimal(vec![2_300, 1_000, 1_000, 2_400, 1_000]),
        ),
        (
            "l_extendedprice",
            decimal(vec![10_000, 20_000, 30_000, 40_000, 50_000]),
        ),
        ("l_discount", decimal(vec![5, 6, 8, 5, 5])),
        (
            "l_shipdate",
            Values::Date(vec![8_766, 9_000, 9_000, 9_000, 9_131]),
        ),
    ])?;
    store.write(name, bytes)?;
    Ok(())
}
