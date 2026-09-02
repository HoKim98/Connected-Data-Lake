#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    sync::Arc,
    vec,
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
use wasm_direct_core::{
    error::Error,
    export,
    fs::{File, FileOptions},
    futures::{StreamExt, TryStreamExt, stream},
    path::PathBuf,
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

const BATCH_ROWS: usize = 65_536;

/// The fixed guest heap this build declares, in bytes.
///
/// The compiler links `__polyasm_heap_bytes` when an image defines it and its
/// 16 MiB default when none does, so this number is this guest's alone. It is
/// read from one 459,938,935-byte `lineitem` file of the measured set: six row
/// groups of about two million rows each, whose four Q6 columns are 16,162,092
/// bytes compressed and 21,820,653 uncompressed at the largest group, with a
/// single column chunk reaching 10,621,341 compressed and 16,281,280
/// uncompressed.
///
/// `read_ranges` collects one `NeedsData` set whole before pushing it, so the
/// compressed side of one row group, 15.4 MiB, is resident by itself, over
/// 16 MiB once the metadata and one decoded batch are added. `push_ranges`
/// then hands those buffers to the decoder, which decompresses into a
/// `BATCH_ROWS`-row batch of one `Date32` and three `Decimal128` columns, 52
/// bytes a row and 3.25 MiB a batch, over page buffers drawn from the 20.8 MiB
/// uncompressed side. 64 MiB covers that peak with the allocator headroom a
/// fixed heap has no other way to obtain.
#[allow(non_upper_case_globals)]
#[unsafe(no_mangle)]
pub static __polyasm_heap_bytes: u64 = 64 * 1024 * 1024;

const Q6_START_DAY: i32 = 8_766;
const Q6_END_DAY: i32 = 9_131;
const OUTPUT_SCALE: i8 = 4;

#[derive(Clone, Debug, Deserialize)]
struct InputFile {
    file: String,
    path: String,
}

#[derive(Debug, Deserialize)]
struct ResultReturnRequest {
    schema_version: String,
    record_id: String,
    files: Vec<InputFile>,
}

#[derive(Debug, Serialize)]
struct RangeEntry {
    ordinal: u64,
    file: String,
    offset_bytes: u64,
    length_bytes: u64,
}

#[derive(Debug, Default)]
struct RangeTrace {
    next_ordinal: u64,
    submission_sequence: Vec<RangeEntry>,
    completion_order: Vec<u64>,
}

#[derive(Debug, Serialize)]
struct ResultReturnResponse {
    schema_version: &'static str,
    record_id: String,
    canonical_scaled_integer: String,
}

#[derive(Debug, Serialize)]
struct TraceArtifact {
    schema_version: &'static str,
    record_id: String,
    phase: String,
    submission_sequence: Vec<RangeEntry>,
    completion_order: Vec<u64>,
}

fn valid_phase(value: &str) -> bool {
    matches!(value, "warmup" | "timed" | "oracle")
}

fn invalid_data(message: &'static str) -> Error {
    Error::InvalidData(format_args!("{message}"))
}

fn parquet_result<T>(result: ::parquet::errors::Result<T>) -> Result<T> {
    result.map_err(|_| invalid_data("Parquet decoding failed"))
}

async fn read_range(file: &File, range: Range<u64>) -> Result<Bytes> {
    let count = range
        .end
        .checked_sub(range.start)
        .ok_or_else(|| invalid_data("invalid Parquet byte range"))?;
    let offset = i64::try_from(range.start)
        .map_err(|_| invalid_data("Parquet byte range exceeds i64"))?;
    let capacity = usize::try_from(count)
        .map_err(|_| invalid_data("Parquet byte range exceeds usize"))?;
    // A guest owns one fixed linear memory, so this is the first allocation a
    // range larger than the remaining guest heap fails on. `with_capacity`
    // would abort the whole work through the guest panic handler, which
    // reaches the host as a bare trap; reserving explicitly keeps the failure
    // a named error the runner can print.
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(capacity)
        .map_err(|_| invalid_data("Parquet range exceeds the guest heap"))?;
    let read = file.read_buf(&mut buffer, offset, count).await?;
    if read != count {
        return Err(invalid_data("short Parquet range read"));
    }
    Ok(Bytes::from(buffer))
}

async fn read_ranges(
    file: &File,
    file_identity: &str,
    ranges: &[Range<u64>],
    depth: usize,
    trace: &mut RangeTrace,
) -> Result<Vec<Bytes>> {
    let mut operations = Vec::with_capacity(ranges.len());
    for (index, range) in ranges.iter().cloned().enumerate() {
        let ordinal = trace.next_ordinal;
        trace.next_ordinal = trace
            .next_ordinal
            .checked_add(1)
            .ok_or_else(|| invalid_data("range ordinal overflow"))?;
        let length_bytes = range
            .end
            .checked_sub(range.start)
            .ok_or_else(|| invalid_data("invalid Parquet byte range"))?;
        trace.submission_sequence.push(RangeEntry {
            ordinal,
            file: file_identity.to_owned(),
            offset_bytes: range.start,
            length_bytes,
        });
        operations.push(async move {
            let bytes = read_range(file, range).await?;
            Ok::<(usize, u64, Bytes), Error>((index, ordinal, bytes))
        });
    }

    let completed: Vec<(usize, u64, Bytes)> = stream::iter(operations)
        .buffer_unordered(depth)
        .try_collect()
        .await?;
    let mut ordered = vec![None; ranges.len()];
    for (index, ordinal, bytes) in completed {
        trace.completion_order.push(ordinal);
        let slot = ordered
            .get_mut(index)
            .ok_or_else(|| invalid_data("range completion index is invalid"))?;
        if slot.replace(bytes).is_some() {
            return Err(invalid_data("duplicate range completion"));
        }
    }
    ordered
        .into_iter()
        .map(|bytes| {
            bytes.ok_or_else(|| invalid_data("missing range completion"))
        })
        .collect()
}

async fn decode_metadata(
    file: &File,
    file_identity: &str,
    depth: usize,
    trace: &mut RangeTrace,
) -> Result<Arc<ParquetMetaData>> {
    let mut decoder = parquet_result(ParquetMetaDataPushDecoder::try_new(
        file.metadata.size,
    ))?
    .with_page_index_policy(PageIndexPolicy::Skip);

    loop {
        match parquet_result(decoder.try_decode())? {
            DecodeResult::NeedsData(ranges) => {
                let buffers =
                    read_ranges(file, file_identity, &ranges, depth, trace)
                        .await?;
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

fn rescale(value: i128, from_scale: i8, to_scale: i8) -> Result<i128> {
    let delta = i16::from(to_scale) - i16::from(from_scale);
    if delta >= 0 {
        value
            .checked_mul(pow10(delta.unsigned_abs().into())?)
            .ok_or_else(|| invalid_data("decimal rescale overflow"))
    } else {
        Ok(value / pow10(delta.unsigned_abs().into())?)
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

fn q6_batch(batch: &RecordBatch) -> Result<i128> {
    let shipdate_index = batch
        .schema()
        .index_of("l_shipdate")
        .map_err(|_| invalid_data("TPC-H Q6 shipdate is missing"))?;
    let shipdate = batch
        .column(shipdate_index)
        .as_any()
        .downcast_ref::<Date32Array>()
        .ok_or_else(|| invalid_data("TPC-H Q6 expects Date32 shipdate"))?;
    let (discount, discount_scale) = decimal_column(batch, "l_discount")?;
    let (quantity, quantity_scale) = decimal_column(batch, "l_quantity")?;
    let (extended_price, price_scale) =
        decimal_column(batch, "l_extendedprice")?;

    let discount_low = decimal_constant(5, discount_scale)?
        .checked_div(100)
        .ok_or_else(|| invalid_data("discount lower-bound overflow"))?;
    let discount_high =
        decimal_constant(7, discount_scale)?
            .checked_div(100)
            .ok_or_else(|| invalid_data("discount upper-bound overflow"))?;
    let quantity_limit = decimal_constant(24, quantity_scale)?;
    let product_scale = price_scale
        .checked_add(discount_scale)
        .ok_or_else(|| invalid_data("decimal product scale overflow"))?;

    let mut revenue = 0_i128;
    for row in 0..batch.num_rows() {
        if shipdate.is_null(row)
            || discount.is_null(row)
            || quantity.is_null(row)
            || extended_price.is_null(row)
        {
            continue;
        }

        let date = shipdate.value(row);
        let disc = discount.value(row);
        let qty = quantity.value(row);
        if (Q6_START_DAY..Q6_END_DAY).contains(&date)
            && (discount_low..=discount_high).contains(&disc)
            && qty < quantity_limit
        {
            let product = extended_price
                .value(row)
                .checked_mul(disc)
                .ok_or_else(|| invalid_data("Q6 revenue overflow"))?;
            let product = rescale(product, product_scale, OUTPUT_SCALE)?;
            revenue = revenue
                .checked_add(product)
                .ok_or_else(|| invalid_data("Q6 revenue overflow"))?;
        }
    }
    Ok(revenue)
}

async fn decode_q6(
    file: &File,
    file_identity: &str,
    metadata: Arc<ParquetMetaData>,
    depth: usize,
    trace: &mut RangeTrace,
) -> Result<i128> {
    let builder =
        parquet_result(ParquetPushDecoderBuilder::try_new_decoder(metadata))?;
    let schema = builder.metadata().file_metadata().schema_descr_ptr();
    let projection = ProjectionMask::columns(
        &schema,
        ["l_shipdate", "l_discount", "l_quantity", "l_extendedprice"],
    );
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
                let buffers =
                    read_ranges(file, file_identity, &ranges, depth, trace)
                        .await?;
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

async fn q6_file(
    input: &InputFile,
    depth: usize,
    trace: &mut RangeTrace,
) -> Result<i128> {
    if input.file.is_empty() || input.path.is_empty() {
        return Err(invalid_data("empty Parquet identity or path"));
    }
    let path = PathBuf::try_from(input.path.as_bytes())?;
    let options = FileOptions::default().read_only();
    let file = File::open(&path, options).await?;
    // Every path out of here closes the file explicitly, error paths
    // included. `File`'s `Drop` closes through a host call the eDMA may
    // complete asynchronously, and a guest has no executor to drive the child
    // that call creates, so a dropped file reports the close failure in place
    // of the decoding error that caused it.
    let revenue = q6_decode(&file, input, depth, trace).await;
    let closed = file.close().await;
    let revenue = revenue?;
    closed?;
    Ok(revenue)
}

async fn q6_decode(
    file: &File,
    input: &InputFile,
    depth: usize,
    trace: &mut RangeTrace,
) -> Result<i128> {
    let metadata = decode_metadata(file, &input.file, depth, trace).await?;
    decode_q6(file, &input.file, metadata, depth, trace).await
}

async fn q6_files(
    files: &[InputFile],
    depth: u32,
) -> Result<(i64, RangeTrace)> {
    let depth = usize::try_from(depth)
        .map_err(|_| invalid_data("invalid read depth"))?;
    if depth == 0 || depth > 8 {
        return Err(invalid_data("read depth must be between 1 and 8"));
    }

    let mut revenue = 0_i128;
    let mut trace = RangeTrace::default();
    if files.is_empty() {
        return Err(invalid_data("no Parquet paths"));
    }
    for input in files {
        revenue = revenue
            .checked_add(q6_file(input, depth, &mut trace).await?)
            .ok_or_else(|| invalid_data("Q6 revenue overflow"))?;
    }
    let revenue = i64::try_from(revenue)
        .map_err(|_| invalid_data("Q6 result exceeds i64"))?;
    Ok((revenue, trace))
}

pub async fn q6(paths: &[u8], depth: u32) -> Result<i64> {
    let mut files = Vec::new();
    let mut lines = paths.split(|byte| *byte == b'\n').peekable();
    while let Some(path) = lines.next() {
        let path = path.strip_suffix(b"\r").unwrap_or(path);
        if path.is_empty() {
            if lines.peek().is_none() {
                break;
            }
            return Err(invalid_data("empty Parquet path"));
        }
        let path = ::core::str::from_utf8(path)
            .map_err(|_| invalid_data("Parquet path is not UTF-8"))?;
        files.push(InputFile {
            file: path.to_owned(),
            path: path.to_owned(),
        });
    }
    q6_files(&files, depth).await.map(|(scalar, _)| scalar)
}

#[::wasm_direct_core::export(namespace = "lakehouse", name = "q6")]
async fn q6_export(
    path_ptr: *const u8,
    path_len: usize,
    depth: u32,
) -> Result<i64> {
    let path = unsafe { ::core::slice::from_raw_parts(path_ptr, path_len) };
    q6(path, depth).await
}

#[derive(Deserialize)]
struct Query {
    depth: u32,
}

#[offload(
    route = r"^/q6$",
    method = "POST",
    arch = "CPU",
    protocol = "L7/http"
)]
pub async fn handle(mut handle: HttpHandle) -> Result<HttpResponse> {
    let Query { depth } = handle.query()?;
    let record_id = handle
        .get_header_first("x-indis26-record-id")
        .ok_or_else(|| invalid_data("missing record identity"))?
        .to_owned();
    let phase = handle
        .get_header_first("x-indis26-phase")
        .ok_or_else(|| invalid_data("missing observation phase"))?
        .to_owned();
    // A guest has no environment and no import section, so the directory that
    // receives the out-of-band trace can only arrive with the request. The
    // host admits the request only when this header repeats its own
    // registered root, so the value is the operator's, never the client's.
    let trace_root = handle
        .get_header_first("x-indis26-trace-root")
        .ok_or_else(|| invalid_data("missing trace root"))?
        .to_owned();
    if !record_id.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
    }) || !valid_phase(&phase)
    {
        return Err(invalid_data("invalid record identity or phase"));
    }
    let body = handle.body().await?;
    let request: ResultReturnRequest = ::serde_json::from_slice(&body)
        .map_err(|_| invalid_data("invalid Result Return request"))?;
    if request.schema_version != "indis26.result-return-request.v1"
        || request.record_id != record_id
        || request.files.is_empty()
    {
        return Err(invalid_data("mismatched Result Return request"));
    }
    let (revenue, trace) = q6_files(&request.files, depth).await?;
    let trace_body = ::serde_json::to_vec(&TraceArtifact {
        schema_version: "indis26.result-return-trace.v1",
        record_id: record_id.clone(),
        phase: phase.clone(),
        submission_sequence: trace.submission_sequence,
        completion_order: trace.completion_order,
    })
    .map_err(|_| invalid_data("Result Return trace serialization failed"))?;
    let trace_path = format!("{trace_root}/{phase}-{record_id}.json");
    let trace_path = PathBuf::try_from(trace_path.as_bytes())?;
    let trace_file =
        File::open(&trace_path, FileOptions::default().create().write_only())
            .await?;
    let written = trace_file.write_all(trace_body).await?;
    if written == 0 {
        return Err(invalid_data("empty Result Return trace"));
    }
    trace_file.flush().await?;
    trace_file.close().await?;
    let body = ::serde_json::to_vec(&ResultReturnResponse {
        schema_version: "indis26.result-return.v1",
        record_id: record_id.clone(),
        canonical_scaled_integer: revenue.to_string(),
    })
    .map_err(|_| invalid_data("Result Return serialization failed"))?;
    let mut response = handle.ok().await?;
    response.append_header("content-type", "application/json");
    response.append_header("x-indis26-record-id", &record_id);
    response.body(body).await
}
