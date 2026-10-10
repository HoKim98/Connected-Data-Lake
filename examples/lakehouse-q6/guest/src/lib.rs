//! TPC-H Q6 over the Parquet files of one wasm-direct-fs table: the export
//! `lakehouse/q6`, the gateway route `/q6` and, under features, the pod works
//! and the column-extent scan.

#![cfg_attr(feature = "fs", feature(decl_macro))]
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::{
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::ops::Range;

use arrow_array::{Array, Date32Array, Decimal128Array, RecordBatch};
use arrow_schema::DataType;
use bytes::Bytes;
use parquet::{
    DecodeResult,
    arrow::{
        ProjectionMask,
        push_decoder::{ParquetPushDecoder, ParquetPushDecoderBuilder},
    },
    file::metadata::{
        PageIndexPolicy, ParquetMetaData, ParquetMetaDataPushDecoder,
    },
};
use serde::{Deserialize, Serialize};
#[cfg(not(feature = "gateway-fs"))]
use wasm_direct_core::export;
use wasm_direct_core::{
    error::Error,
    futures::{StreamExt, TryStreamExt, stream},
    result::Result,
};
use wasm_direct_fs::Filesystem;
use wasm_direct_http::{HttpHandle, HttpResponse};
#[cfg(not(feature = "gateway-fs"))]
use wasm_direct_http::{LazyHttpHandle, offload};

use self::consts::{
    BATCH_ROWS, MAX_DEPTH, OUTPUT_SCALE, Q6_COLUMNS, Q6_END_DAY, Q6_START_DAY,
    RESULT_RETURN_SCHEMA,
};

#[cfg(feature = "fs")]
mod columns;
mod consts;
#[cfg(feature = "gateway-fs")]
mod content;
#[cfg(feature = "gateway-fs")]
mod route;
#[cfg(feature = "fs")]
mod scan;
#[cfg(feature = "works")]
mod works;

#[derive(Debug, Deserialize)]
struct ResultReturnRequest {
    record_id: String,
    root: String,
    files: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ResultReturnResponse<'a> {
    schema_version: &'static str,
    record_id: &'a str,
    canonical_scaled_integer: String,
}

/// Answers the `'static` copy of `root`, one per distinct root.
fn interned(root: String) -> &'static str {
    static ROOTS: spin::Mutex<Vec<&'static str>> = spin::Mutex::new(Vec::new());
    let mut roots = ROOTS.lock();
    if let Some(found) = roots.iter().find(|found| **found == root) {
        return found;
    }
    let root = root.leak();
    roots.push(root);
    root
}

fn invalid_data(message: &'static str) -> Error {
    Error::InvalidData(format_args!("{message}"))
}

fn parquet_result<T>(result: ::parquet::errors::Result<T>) -> Result<T> {
    result.map_err(|_| invalid_data("Parquet decoding failed"))
}

/// Reads the bytes of `range` of the file `name`.
async fn read_range(
    fs: Filesystem,
    name: &str,
    range: Range<u64>,
) -> Result<Bytes> {
    let count = range
        .end
        .checked_sub(range.start)
        .ok_or_else(|| invalid_data("invalid Parquet byte range"))?;
    let bytes = fs.read_range(name, range.start, count).await?;
    if u64::try_from(bytes.len()).ok() != Some(count) {
        return Err(invalid_data("short Parquet range read"));
    }
    Ok(Bytes::from(bytes))
}

/// Reads `ranges` of the file `name`, `depth` reads in flight, in the order
/// of `ranges`.
async fn read_ranges(
    fs: Filesystem,
    name: &str,
    ranges: &[Range<u64>],
    depth: usize,
) -> Result<Vec<Bytes>> {
    stream::iter(ranges.iter().cloned())
        .map(|range| read_range(fs, name, range))
        .buffered(depth)
        .try_collect()
        .await
}

async fn decode_metadata(
    fs: Filesystem,
    name: &str,
    depth: usize,
) -> Result<Arc<ParquetMetaData>> {
    let size = fs.stat(name).await?.size;
    let mut decoder =
        parquet_result(ParquetMetaDataPushDecoder::try_new(size))?
            .with_page_index_policy(PageIndexPolicy::Skip);

    loop {
        match parquet_result(decoder.try_decode())? {
            DecodeResult::NeedsData(ranges) => {
                let buffers = read_ranges(fs, name, &ranges, depth).await?;
                parquet_result(decoder.push_ranges(ranges, buffers))?;
            }
            DecodeResult::Data(metadata) => return Ok(Arc::new(metadata)),
            DecodeResult::Finished => {
                return Err(invalid_data(
                    "metadata decoder finished without metadata",
                ));
            }
        }
    }
}

fn decimal_scale(array: &dyn Array) -> Result<i8> {
    match array.data_type() {
        DataType::Decimal128(_, scale) => Ok(*scale),
        _ => Err(invalid_data("TPC-H Q6 expects Decimal128 columns")),
    }
}

fn pow10(exponent: u32) -> Result<i128> {
    10_i128
        .checked_pow(exponent)
        .ok_or_else(|| invalid_data("decimal scale overflow"))
}

fn decimal_constant(integer: i128, scale: i8) -> Result<i128> {
    if scale < 0 {
        let divisor = pow10(scale.unsigned_abs().into())?;
        Ok(integer / divisor)
    } else {
        integer
            .checked_mul(pow10(scale.unsigned_abs().into())?)
            .ok_or_else(|| invalid_data("decimal constant overflow"))
    }
}

/// How a sum of `price × discount` at the product scale reaches
/// [`OUTPUT_SCALE`]: a product scale at or below it multiplies the total
/// once, which equals the sum of the rescaled rows; a larger one divides
/// each row.
#[derive(Copy, Clone)]
enum Rescale {
    /// Multiplies the total by the power of ten.
    Total(i128),
    /// Divides each row by the power of ten.
    Row(i128),
}

impl Rescale {
    /// The rescale from `product_scale` to [`OUTPUT_SCALE`].
    fn new(product_scale: i8) -> Result<Self> {
        let delta = i16::from(OUTPUT_SCALE) - i16::from(product_scale);
        let factor = pow10(delta.unsigned_abs().into())?;
        Ok(if delta >= 0 {
            Self::Total(factor)
        } else {
            Self::Row(factor)
        })
    }

    /// The share of one row's `product` in the sum [`Self::total`] takes.
    #[inline]
    fn row(self, product: i128) -> i128 {
        match self {
            Self::Total(_) => product,
            Self::Row(divisor) => product / divisor,
        }
    }

    /// The sum of the [`Self::row`] shares at [`OUTPUT_SCALE`].
    fn total(self, sum: i128) -> Result<i128> {
        match self {
            Self::Total(factor) => sum
                .checked_mul(factor)
                .ok_or_else(|| invalid_data("decimal rescale overflow")),
            Self::Row(_) => Ok(sum),
        }
    }
}

/// The Q6 constants at the decimal scales of one file's columns: the
/// discount bounds 0.05 and 0.07, the quantity limit 24 and the scale of
/// `price × discount`.
struct Constants {
    discount_low: i128,
    discount_high: i128,
    quantity_limit: i128,
    product_scale: i8,
}

impl Constants {
    /// The constants for columns at the given decimal scales.
    fn new(
        discount_scale: i8,
        quantity_scale: i8,
        price_scale: i8,
    ) -> Result<Self> {
        Ok(Self {
            discount_low: decimal_constant(5, discount_scale)? / 100,
            discount_high: decimal_constant(7, discount_scale)? / 100,
            quantity_limit: decimal_constant(24, quantity_scale)?,
            product_scale: price_scale.checked_add(discount_scale).ok_or_else(
                || invalid_data("decimal product scale overflow"),
            )?,
        })
    }
}

fn decimal_column<'a>(
    batch: &'a RecordBatch,
    name: &str,
) -> Result<(&'a Decimal128Array, i8)> {
    let index = batch
        .schema()
        .index_of(name)
        .map_err(|_| invalid_data("TPC-H Q6 column is missing"))?;
    let array = batch.column(index);
    let scale = decimal_scale(array.as_ref())?;
    let array = array
        .as_any()
        .downcast_ref::<Decimal128Array>()
        .ok_or_else(|| invalid_data("TPC-H Q6 decimal type mismatch"))?;
    Ok((array, scale))
}

/// The Q6 revenue of one decoded batch at [`OUTPUT_SCALE`]: one pass over
/// the value slices of its four columns, rows with a null in any of them
/// left out.
fn q6_batch(batch: &RecordBatch) -> Result<i128> {
    let [shipdate, discount, quantity, price] = Q6_COLUMNS;
    let shipdate_index = batch
        .schema()
        .index_of(shipdate)
        .map_err(|_| invalid_data("TPC-H Q6 shipdate is missing"))?;
    let shipdate = batch
        .column(shipdate_index)
        .as_any()
        .downcast_ref::<Date32Array>()
        .ok_or_else(|| invalid_data("TPC-H Q6 expects Date32 shipdate"))?;
    let (discount, discount_scale) = decimal_column(batch, discount)?;
    let (quantity, quantity_scale) = decimal_column(batch, quantity)?;
    let (extended_price, price_scale) = decimal_column(batch, price)?;

    let Constants {
        discount_low,
        discount_high,
        quantity_limit,
        product_scale,
    } = Constants::new(discount_scale, quantity_scale, price_scale)?;
    let rescale = Rescale::new(product_scale)?;
    let nulls = [
        shipdate.nulls(),
        discount.nulls(),
        quantity.nulls(),
        extended_price.nulls(),
    ];

    let mut sum = 0_i128;
    for (row, (((date, disc), qty), price)) in shipdate
        .values()
        .iter()
        .zip(discount.values().iter())
        .zip(quantity.values().iter())
        .zip(extended_price.values().iter())
        .enumerate()
    {
        if !(Q6_START_DAY..Q6_END_DAY).contains(date)
            || !(discount_low..=discount_high).contains(disc)
            || *qty >= quantity_limit
            || nulls.iter().flatten().any(|nulls| nulls.is_null(row))
        {
            continue;
        }
        let product = price
            .checked_mul(*disc)
            .ok_or_else(|| invalid_data("Q6 revenue overflow"))?;
        sum = sum
            .checked_add(rescale.row(product))
            .ok_or_else(|| invalid_data("Q6 revenue overflow"))?;
    }
    rescale.total(sum)
}

/// The Q6 revenue of the stored Parquet file `name`.
async fn q6_file(fs: Filesystem, name: &str, depth: usize) -> Result<i128> {
    let metadata = decode_metadata(fs, name, depth).await?;
    let builder =
        parquet_result(ParquetPushDecoderBuilder::try_new_decoder(metadata))?;
    let schema = builder.metadata().file_metadata().schema_descr_ptr();
    let projection = ProjectionMask::columns(&schema, Q6_COLUMNS);
    let mut decoder: ParquetPushDecoder = parquet_result(
        builder
            .with_projection(projection)
            .with_batch_size(BATCH_ROWS)
            .build(),
    )?;

    let mut revenue = 0_i128;
    loop {
        match parquet_result(decoder.try_decode())? {
            DecodeResult::NeedsData(ranges) => {
                let buffers = read_ranges(fs, name, &ranges, depth).await?;
                parquet_result(decoder.push_ranges(ranges, buffers))?;
            }
            DecodeResult::Data(batch) => {
                revenue = revenue
                    .checked_add(q6_batch(&batch)?)
                    .ok_or_else(|| invalid_data("Q6 revenue overflow"))?;
            }
            DecodeResult::Finished => return Ok(revenue),
        }
    }
}

/// The Q6 revenue of the stored Parquet files `names`, `depth` ranged reads
/// in flight per file.
async fn q6_files(fs: Filesystem, names: &[String], depth: u32) -> Result<i64> {
    if !(1..=MAX_DEPTH).contains(&depth) {
        return Err(invalid_data("read depth must be between 1 and 8"));
    }
    let depth = usize::try_from(depth)
        .map_err(|_| invalid_data("invalid read depth"))?;
    if names.is_empty() {
        return Err(invalid_data("zero Parquet files"));
    }

    let mut revenue = 0_i128;
    for name in names {
        revenue = revenue
            .checked_add(q6_file(fs, name, depth).await?)
            .ok_or_else(|| invalid_data("Q6 revenue overflow"))?;
    }
    i64::try_from(revenue).map_err(|_| invalid_data("Q6 result exceeds i64"))
}

/// The Q6 revenue of the lines of `input`: the table root, then one stored
/// Parquet file name per line.
pub async fn q6(input: &[u8], depth: u32) -> Result<i64> {
    let input = ::core::str::from_utf8(input)
        .map_err(|_| invalid_data("Q6 input is UTF-8 text"))?;
    let mut lines =
        input.lines().map(str::trim).filter(|line| !line.is_empty());
    let root = lines
        .next()
        .ok_or_else(|| invalid_data("Q6 input names a table root"))?;
    let names: Vec<String> = lines.map(ToString::to_string).collect();
    let fs = Filesystem::new(interned(root.to_string()));
    q6_files(fs, &names, depth).await
}

#[::wasm_direct_core::export(namespace = "lakehouse", name = "q6")]
async fn q6_export(
    input_ptr: *const u8,
    input_len: usize,
    depth: u32,
) -> Result<i64> {
    // SAFETY: the host allocated `input_len` guest bytes at `input_ptr` and
    // filled them before the call.
    let input = unsafe { ::core::slice::from_raw_parts(input_ptr, input_len) };
    q6(input, depth).await
}

#[derive(Deserialize)]
struct Query {
    depth: u32,
}

// The `gateway-fs` artifact publishes `/q6-fs` (`src/route.rs`) as its one
// route.
#[cfg_attr(
    not(feature = "gateway-fs"),
    offload(route = r"^/q6$", method = "POST", protocol = "L7/http")
)]
pub async fn handle(mut handle: HttpHandle) -> Result<HttpResponse> {
    let Query { depth } = handle.query()?;
    let body = handle.body().await?;
    let ResultReturnRequest {
        record_id,
        root,
        files,
    } = ::serde_json::from_slice(&body)
        .map_err(|_| invalid_data("invalid Result Return request"))?;
    let fs = Filesystem::new(interned(root));
    let revenue = q6_files(fs, &files, depth).await?;
    let body = ::serde_json::to_vec(&ResultReturnResponse {
        schema_version: RESULT_RETURN_SCHEMA,
        record_id: &record_id,
        canonical_scaled_integer: revenue.to_string(),
    })
    .map_err(|_| invalid_data("Result Return serialization failed"))?;
    let mut response = handle.ok().await?;
    response.append_header("content-type", "application/json");
    response.append_header("x-lakehouse-record-id", &record_id);
    response.body(body).await
}
