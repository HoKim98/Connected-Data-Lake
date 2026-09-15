//! Wire constants for model checkpoint containers.

pub const SAFETENSORS_PREFIX_BYTES: usize = 8;
pub const JSON_OBJECT_START: u8 = b'{';
pub const BPE_MERGES_HEADER: &str = "#version: 0.2";
pub const JSON_HEX_DIGITS: usize = 4;
pub const JSON_HEX_RADIX: u32 = 16;
pub const JSON_DECIMAL_RADIX: usize = 10;
pub const JSON_CONTROL_LIMIT: char = '\u{20}';
pub const SURROGATE_HIGH_START: u32 = 0xd800;
pub const SURROGATE_HIGH_END: u32 = 0xdbff;
pub const SURROGATE_LOW_START: u32 = 0xdc00;
pub const SURROGATE_LOW_END: u32 = 0xdfff;
pub const SURROGATE_SHIFT: u32 = 10;
pub const SURROGATE_BASE: u32 = 0x10000;
/// Example importer limits; callers choose their own const index capacities.
pub const EXAMPLE_TENSOR_CAPACITY: usize = 4096;
pub const EXAMPLE_RANK_CAPACITY: usize = 8;
/// Protobuf wire limits and ONNX field identifiers.
pub const PROTO_VARINT_BITS: u32 = 7;
pub const PROTO_VARINT_MASK: u8 = 0x7f;
pub const PROTO_CONTINUATION: u8 = 0x80;
pub const PROTO_LAST_SHIFT: u32 = 63;
pub const PROTO_FIELD_SHIFT: u32 = 3;
pub const PROTO_WIRE_MASK: u64 = 7;
pub const PROTO_FIELD_MAX: u64 = 0x1fff_ffff;
pub const PROTO_VARINT: u64 = 0;
pub const PROTO_FIXED64: u64 = 1;
pub const PROTO_BYTES: u64 = 2;
pub const PROTO_FIXED32: u64 = 5;
pub const PROTO_U64_BYTES: usize = 8;
pub const PROTO_U32_BYTES: usize = 4;
pub const ONNX_MODEL_GRAPH: u32 = 7;
pub const ONNX_GRAPH_INITIALIZER: u32 = 5;
pub const ONNX_GRAPH_SPARSE: u32 = 15;
pub const ONNX_TENSOR_DIMS: u32 = 1;
pub const ONNX_TENSOR_DTYPE: u32 = 2;
pub const ONNX_TENSOR_SEGMENT: u32 = 3;
pub const ONNX_TENSOR_FLOAT: u32 = 4;
pub const ONNX_TENSOR_INT32: u32 = 5;
pub const ONNX_TENSOR_STRING: u32 = 6;
pub const ONNX_TENSOR_INT64: u32 = 7;
pub const ONNX_TENSOR_NAME: u32 = 8;
pub const ONNX_TENSOR_RAW: u32 = 9;
pub const ONNX_TENSOR_DOUBLE: u32 = 10;
pub const ONNX_TENSOR_UINT64: u32 = 11;
pub const ONNX_TENSOR_EXTERNAL: u32 = 13;
pub const ONNX_TENSOR_LOCATION: u32 = 14;
pub const ONNX_DTYPE_F32: u64 = 1;
pub const ONNX_DTYPE_F16: u64 = 10;
pub const ONNX_DTYPE_BF16: u64 = 16;
pub const ONNX_EXTERNAL_KEY: u32 = 1;
pub const ONNX_EXTERNAL_VALUE: u32 = 2;
pub const ONNX_LOCATION_EXTERNAL: u64 = 1;

/// Maximum descriptors in the allocation-free projection guest.
pub const EXAMPLE_GUEST_TENSORS: usize = 8;

/// GGUF v3 framing and primitive metadata widths.
pub const GGUF_MAGIC: &[u8] = b"GGUF";
pub const GGUF_VERSION: u32 = 3;
pub const GGUF_ALIGNMENT: usize = 32;
pub const GGUF_ALIGNMENT_UNIT: usize = 8;
pub const GGUF_KEY_BYTES: usize = 65535;
pub const GGUF_NAME_BYTES: usize = 64;
pub const GGUF_MAX_RANK: usize = 4;
pub const GGUF_METADATA_DEPTH: usize = 16;
pub const GGUF_U32_BYTES: usize = 4;
pub const GGUF_U64_BYTES: usize = 8;
pub const GGUF_VALUE_U32: u32 = 4;
pub const GGUF_VALUE_BOOL: u32 = 7;
pub const GGUF_VALUE_STRING: u32 = 8;
pub const GGUF_VALUE_ARRAY: u32 = 9;
pub const GGUF_VALUE_WIDTHS: [usize; 13] =
    [1, 1, 2, 2, 4, 4, 4, 1, 0, 0, 8, 8, 8];
pub const GGUF_TYPE_F32: u32 = 0;
pub const GGUF_TYPE_F16: u32 = 1;
pub const GGUF_TYPE_BF16: u32 = 30;

pub const GGUF_TYPE_Q4_0: u32 = 2;
pub const GGUF_TYPE_Q8_0: u32 = 8;
pub const GGUF_QUANTIZATION_VERSION: u32 = 2;

/// Allocation-free Hugging Face Qwen3 name construction.
pub const MODEL_NAME_BYTES: usize = 128;
pub const QWEN_LAYER_PREFIX: &str = "model.layers.";
pub const QWEN_EMBEDDING: &str = "model.embed_tokens.weight";
pub const QWEN_FINAL_NORM: &str = "model.norm.weight";
pub const QWEN_OUTPUT_HEAD: &str = "lm_head.weight";
pub const QWEN_LAYER_NAMES: crate::layer::Names<'static> =
    crate::layer::Names {
        query: "self_attn.q_proj.weight",
        key: "self_attn.k_proj.weight",
        value: "self_attn.v_proj.weight",
        output: "self_attn.o_proj.weight",
        gate: "mlp.gate_proj.weight",
        up: "mlp.up_proj.weight",
        down: "mlp.down_proj.weight",
        attention_norm: Some("input_layernorm.weight"),
        feedforward_norm: Some("post_attention_layernorm.weight"),
        query_norm: Some("self_attn.q_norm.weight"),
        key_norm: Some("self_attn.k_norm.weight"),
    };
/// The reversible byte-level BPE alphabet, excluding whitespace and controls.
pub const TOKEN_DIRECT_RANGES: [(u32, u32); 3] =
    [(33, 126), (161, 172), (174, 255)];
pub const TOKEN_BYTE_COUNT: u32 = 256;
