//! The Q6 filter and sum over the PLAIN values of the four Q6 columns of one
//! file: `l_shipdate` (INT32 days), `l_discount`, `l_quantity` and
//! `l_extendedprice` (INT64 decimals), each a little-endian byte run.
//!
//! [`q6_scan`] carries a placement hint: `marker::<Accelerator, arch::Host,
//! _>` by default, `marker::<Accelerator, arch::Npu, _>` under the `npu`
//! feature. A host that admits the callee against the PolyASM interpreter
//! runs a native scan over guest memory, a runtime with an RNGD card serves
//! the NPU hint there, and every other host runs the guest body. Every
//! placement gives the same total.

use polyasm::property::{Accelerator, arch, marker};
use wasm_direct_core::result::Result;

use crate::{
    OUTPUT_SCALE, Q6_END_DAY, Q6_START_DAY, decimal_constant, invalid_data,
    rescale,
};

/// The architecture the call site of [`q6_scan`] names.
#[cfg(not(feature = "npu"))]
type Placement = arch::Host;
#[cfg(feature = "npu")]
type Placement = arch::Npu;

/// The Q6 constants at the decimal scales of one file's columns, by the
/// rules of `q6_batch`. C layout: [`q6_scan`] reads the first five fields
/// at offsets 0, 4, 8, 16 and 24.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct Bounds {
    start_day: i32,
    end_day: i32,
    discount_low: i64,
    discount_high: i64,
    quantity_limit: i64,
    product_scale: i8,
}

fn narrow(value: i128) -> Result<i64> {
    i64::try_from(value).map_err(|_| invalid_data("Q6 constant exceeds i64"))
}

impl Bounds {
    /// The constants for columns at the given decimal scales.
    pub fn new(
        discount_scale: i8,
        quantity_scale: i8,
        price_scale: i8,
    ) -> Result<Self> {
        Ok(Self {
            start_day: Q6_START_DAY,
            end_day: Q6_END_DAY,
            discount_low: narrow(decimal_constant(5, discount_scale)? / 100)?,
            discount_high: narrow(decimal_constant(7, discount_scale)? / 100)?,
            quantity_limit: narrow(decimal_constant(24, quantity_scale)?)?,
            product_scale: price_scale.checked_add(discount_scale).ok_or_else(
                || invalid_data("decimal product scale overflow"),
            )?,
        })
    }
}

/// What one [`q6_scan`] adds up. C layout: `revenue` at offset 0,
/// `overflow` at offset 16.
#[repr(C)]
#[derive(Default)]
pub struct Total {
    /// The sum of `price × discount` over the rows that pass, at the
    /// product scale.
    pub revenue: i128,
    /// Whether that sum left the `i128` range.
    pub overflow: bool,
}

/// The Q6 revenue of one file at [`OUTPUT_SCALE`]. A product scale at or
/// below the output scale rescales the file total of [`q6_scan`] once,
/// which equals the sum of the rescaled rows; a larger one rescales each
/// row, as `q6_batch` does.
pub fn q6(
    shipdate: &[u8],
    discount: &[u8],
    quantity: &[u8],
    price: &[u8],
    bounds: &Bounds,
) -> Result<i128> {
    let (dates, _) = shipdate.as_chunks::<4>();
    let (discounts, _) = discount.as_chunks::<8>();
    let (quantities, _) = quantity.as_chunks::<8>();
    let (prices, _) = price.as_chunks::<8>();
    let rows = dates.len();
    if discounts.len() != rows
        || quantities.len() != rows
        || prices.len() != rows
    {
        return Err(invalid_data("Q6 columns differ in length"));
    }
    if bounds.product_scale <= OUTPUT_SCALE {
        let mut total = Total::default();
        marker::<Accelerator, Placement, _>(q6_scan)(
            dates, discounts, quantities, prices, bounds, &mut total,
        );
        if total.overflow {
            return Err(invalid_data("Q6 revenue overflow"));
        }
        return rescale(total.revenue, bounds.product_scale, OUTPUT_SCALE);
    }
    sum(dates, discounts, quantities, prices, bounds, |product| {
        rescale(product, bounds.product_scale, OUTPUT_SCALE)
    })
}

/// The sum of `price × discount` over the rows of the four columns that
/// pass the Q6 predicate, into `total`: `i128` products, a wrapping sum and
/// its overflow. The shortest column decides the rows; the ship date
/// decides first, the other columns load only for the rows it lets through,
/// and each range check is one unsigned compare of wrapped differences.
pub fn q6_scan(
    dates: &[[u8; 4]],
    discounts: &[[u8; 8]],
    quantities: &[[u8; 8]],
    prices: &[[u8; 8]],
    bounds: &Bounds,
    total: &mut Total,
) {
    let rows = dates
        .len()
        .min(discounts.len())
        .min(quantities.len())
        .min(prices.len());
    let days = bounds
        .end_day
        .wrapping_sub(bounds.start_day)
        .cast_unsigned();
    let discounts_span = bounds
        .discount_high
        .wrapping_sub(bounds.discount_low)
        .cast_unsigned();
    let mut revenue = 0_i128;
    let mut overflow = false;
    for row in 0..rows {
        // SAFETY: `row` stays below `rows`, the length of the shortest of
        // the four columns.
        let date = i32::from_le_bytes(unsafe { *dates.get_unchecked(row) });
        if date.wrapping_sub(bounds.start_day).cast_unsigned() >= days {
            continue;
        }
        // SAFETY: as above.
        let discount =
            i64::from_le_bytes(unsafe { *discounts.get_unchecked(row) });
        if discount.wrapping_sub(bounds.discount_low).cast_unsigned()
            > discounts_span
        {
            continue;
        }
        // SAFETY: as above.
        if i64::from_le_bytes(unsafe { *quantities.get_unchecked(row) })
            >= bounds.quantity_limit
        {
            continue;
        }
        // SAFETY: as above.
        let price = i64::from_le_bytes(unsafe { *prices.get_unchecked(row) });
        let (sum, carried) =
            revenue.overflowing_add(i128::from(price) * i128::from(discount));
        revenue = sum;
        overflow |= carried;
    }
    total.revenue = revenue;
    total.overflow = overflow;
}

/// The sum of `scale(price × discount)` over the rows that pass the Q6
/// predicate, for a product scale above [`OUTPUT_SCALE`]. The ship date
/// decides first, and the other columns load only for the rows it lets
/// through; each range check is one unsigned compare.
#[inline(always)]
fn sum(
    dates: &[[u8; 4]],
    discounts: &[[u8; 8]],
    quantities: &[[u8; 8]],
    prices: &[[u8; 8]],
    bounds: &Bounds,
    scale: impl Fn(i128) -> Result<i128>,
) -> Result<i128> {
    let rows = dates
        .len()
        .min(discounts.len())
        .min(quantities.len())
        .min(prices.len());
    let days = bounds
        .end_day
        .wrapping_sub(bounds.start_day)
        .cast_unsigned();
    let discounts_span = bounds
        .discount_high
        .wrapping_sub(bounds.discount_low)
        .cast_unsigned();
    let mut total = 0_i128;
    for row in 0..rows {
        // SAFETY: `row` stays below `rows`, the length of the shortest of
        // the four columns.
        let date = i32::from_le_bytes(unsafe { *dates.get_unchecked(row) });
        if date.wrapping_sub(bounds.start_day).cast_unsigned() >= days {
            continue;
        }
        // SAFETY: as above.
        let discount =
            i64::from_le_bytes(unsafe { *discounts.get_unchecked(row) });
        if discount.wrapping_sub(bounds.discount_low).cast_unsigned()
            > discounts_span
        {
            continue;
        }
        // SAFETY: as above.
        if i64::from_le_bytes(unsafe { *quantities.get_unchecked(row) })
            >= bounds.quantity_limit
        {
            continue;
        }
        // SAFETY: as above.
        let price = i64::from_le_bytes(unsafe { *prices.get_unchecked(row) });
        total = total
            .checked_add(scale(i128::from(price) * i128::from(discount))?)
            .ok_or_else(|| invalid_data("Q6 revenue overflow"))?;
    }
    Ok(total)
}
