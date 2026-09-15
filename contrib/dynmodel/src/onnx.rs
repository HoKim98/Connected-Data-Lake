//! Named dense initializers from an ONNX ModelProto, without executing its
//! graph.

use crate::{
    consts::*,
    external::External,
    payload::Payload,
    protobuf::{Cursor, Value},
};
use wasm_direct_core::math::{
    consts::{ONE, ZERO},
    weights::Dtype,
};

#[derive(Clone, Copy, Debug)]
pub struct Onnx<'a> {
    graph: &'a [u8],
}

impl<'a> Onnx<'a> {
    /// Locates one graph and validates outer protobuf framing. This is a weight
    /// importer, not an ONNX operator/schema validator.
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        let mut fields = Cursor::new(bytes);
        let mut graph = None;
        while let Some((field, value)) = fields.next()? {
            if field == ONNX_MODEL_GRAPH {
                if graph.is_some() {
                    return None;
                }
                graph = Some(value.bytes()?);
            }
        }
        Some(Self { graph: graph? })
    }

    /// Imports the requested F32/F16/BF16 raw-data initializer. Repeated/packed
    /// dimensions are accepted. Duplicate matching names are rejected.
    /// External files require `tensor_with`; sparse and typed repeated data
    /// remain unsupported.
    pub fn tensor<const RANK: usize>(
        &self,
        name: &str,
    ) -> Option<Payload<'a, RANK, Dtype>> {
        self.tensor_with(name, |_| None)
    }

    /// Resolves external locations using a caller-owned byte source. The reader
    /// receives a validated relative path and returns the complete file bytes.
    /// Offsets/lengths are checked here. Checksummed external data is currently
    /// rejected; the importer does not claim to verify a checksum.
    pub fn tensor_with<const RANK: usize>(
        &self,
        name: &str,
        mut read: impl FnMut(&str) -> Option<&'a [u8]>,
    ) -> Option<Payload<'a, RANK, Dtype>> {
        let mut fields = Cursor::new(self.graph);
        let mut found = None;
        while let Some((field, value)) = fields.next()? {
            if field == ONNX_GRAPH_SPARSE {
                return None;
            }
            if field != ONNX_GRAPH_INITIALIZER {
                continue;
            }
            let bytes = value.bytes()?;
            if tensor_name(bytes)? == name {
                if found.is_some() {
                    return None;
                }
                found = Some(tensor(bytes, &mut read)?);
            }
        }
        found
    }
}

fn tensor_name(bytes: &[u8]) -> Option<&str> {
    let mut fields = Cursor::new(bytes);
    let mut name = None;
    while let Some((field, value)) = fields.next()? {
        if field == ONNX_TENSOR_NAME {
            if name.is_some() {
                return None;
            }
            name = Some(core::str::from_utf8(value.bytes()?).ok()?);
        }
    }
    name.filter(|name| !name.is_empty())
}

fn tensor<'a, const RANK: usize>(
    bytes: &'a [u8],
    read: impl FnMut(&str) -> Option<&'a [u8]>,
) -> Option<Payload<'a, RANK, Dtype>> {
    let mut fields = Cursor::new(bytes);
    let mut dimensions = [ZERO; RANK];
    let mut rank = ZERO;
    let mut dtype = None;
    let mut raw = None;
    let mut location = None;
    let mut external = External::default();
    while let Some((field, value)) = fields.next()? {
        match field {
            ONNX_TENSOR_DIMS => {
                let mut add = |value| {
                    let value = i64::try_from(value).ok()?;
                    *dimensions.get_mut(rank)? = usize::try_from(value).ok()?;
                    rank += ONE;
                    Some(())
                };
                match value {
                    Value::Integer(value) => add(value)?,
                    Value::Bytes(bytes) => {
                        let mut packed = Cursor::new(bytes);
                        while !packed.empty() {
                            add(packed.integer()?)?;
                        }
                    }
                    _ => return None,
                }
            }
            ONNX_TENSOR_DTYPE => {
                if dtype.is_some() {
                    return None;
                }
                dtype = Some(match value.integer()? {
                    ONNX_DTYPE_F32 => Dtype::F32,
                    ONNX_DTYPE_F16 => Dtype::F16,
                    ONNX_DTYPE_BF16 => Dtype::BF16,
                    _ => return None,
                });
            }
            ONNX_TENSOR_RAW => {
                if raw.is_some() {
                    return None;
                }
                raw = Some(value.bytes()?);
            }
            ONNX_TENSOR_LOCATION => {
                if location.is_some() {
                    return None;
                }
                let value = value.integer()?;
                if value != u64::try_from(ZERO).ok()?
                    && value != ONNX_LOCATION_EXTERNAL
                {
                    return None;
                }
                location = Some(value);
            }
            ONNX_TENSOR_EXTERNAL => external.field(value.bytes()?)?,
            ONNX_TENSOR_SEGMENT | ONNX_TENSOR_FLOAT | ONNX_TENSOR_INT32
            | ONNX_TENSOR_STRING | ONNX_TENSOR_INT64 | ONNX_TENSOR_DOUBLE
            | ONNX_TENSOR_UINT64 => return None,
            _ => (),
        }
    }
    if rank != RANK {
        return None;
    }
    if location == Some(ONNX_LOCATION_EXTERNAL) {
        if raw.is_some() {
            return None;
        }
        return Payload::new(external.resolve(read)?, dimensions, dtype?);
    }
    if external.present() {
        return None;
    }
    let raw = match raw {
        Some(bytes) => bytes,
        None if dimensions.contains(&ZERO) => &[],
        None => return None,
    };
    Payload::new(raw, dimensions, dtype?)
}
