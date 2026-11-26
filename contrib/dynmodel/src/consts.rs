//! Every constant this crate defines: checkpoint wire numbers, tokenizer
//! alphabets and the published Qwen3 geometry.

/// How many bytes the little-endian header length of a Safetensors file
/// occupies.
pub const SAFETENSORS_PREFIX_BYTES: usize = 8;

/// The byte a Safetensors JSON header opens with.
pub const JSON_OBJECT_START: u8 = b'{';

/// The first line of a GPT-2-style `merges.txt`.
pub const BPE_MERGES_HEADER: &str = "#version: 0.2";

/// Case-insensitive apostrophe suffixes in the Qwen3 pre-tokenizer.
pub const QWEN_APOSTROPHE_SUFFIXES: &[&str] =
    &["'s", "'t", "'re", "'ve", "'m", "'ll", "'d", "'ſ"];

/// The Unicode general categories the pre-tokenizer reads as letters.
pub const UNICODE_LETTER_CATEGORIES: &[&str] = &["Lu", "Ll", "Lt", "Lm", "Lo"];

/// The Unicode general categories the pre-tokenizer reads as numbers.
pub const UNICODE_NUMBER_CATEGORIES: &[&str] = &["Nd", "Nl", "No"];

/// The largest Unicode scalar value.
pub const UNICODE_MAX: u32 = 0x10ffff;

/// The inclusive scalar ranges of the Unicode `White_Space` property.
pub const UNICODE_WHITE_SPACE: &[(u32, u32)] = &[
    (0x0009, 0x000d),
    (0x0020, 0x0020),
    (0x0085, 0x0085),
    (0x00a0, 0x00a0),
    (0x1680, 0x1680),
    (0x2000, 0x200a),
    (0x2028, 0x2029),
    (0x202f, 0x202f),
    (0x205f, 0x205f),
    (0x3000, 0x3000),
];

/// How many hexadecimal digits a JSON `\u` escape carries.
pub const JSON_HEX_DIGITS: usize = 4;

/// The radix of a JSON `\u` escape and of a Unicode data file's scalars.
pub const JSON_HEX_RADIX: u32 = 16;

/// The radix of a JSON integer.
pub const JSON_DECIMAL_RADIX: usize = 10;

/// The first character a JSON string carries unescaped.
pub const JSON_CONTROL_LIMIT: char = '\u{20}';

/// The first high surrogate of a UTF-16 pair.
pub const SURROGATE_HIGH_START: u32 = 0xd800;

/// The last high surrogate of a UTF-16 pair.
pub const SURROGATE_HIGH_END: u32 = 0xdbff;

/// The first low surrogate of a UTF-16 pair.
pub const SURROGATE_LOW_START: u32 = 0xdc00;

/// The last low surrogate of a UTF-16 pair.
pub const SURROGATE_LOW_END: u32 = 0xdfff;

/// How many bits of the scalar a high surrogate carries above the low one.
pub const SURROGATE_SHIFT: u32 = 10;

/// The first scalar a UTF-16 surrogate pair spells.
pub const SURROGATE_BASE: u32 = 0x10000;

/// Example importer limits; callers choose their own const index capacities.
pub const EXAMPLE_TENSOR_CAPACITY: usize = 4096;

/// The largest tensor rank the example importers index.
pub const EXAMPLE_RANK_CAPACITY: usize = 8;

/// How many payload bits one protobuf varint byte carries.
pub const PROTO_VARINT_BITS: u32 = 7;

/// The payload bits of one protobuf varint byte.
pub const PROTO_VARINT_MASK: u8 = 0x7f;

/// The continuation bit of a protobuf varint byte.
pub const PROTO_CONTINUATION: u8 = 0x80;

/// The shift of the tenth varint byte of a 64-bit value.
pub const PROTO_LAST_SHIFT: u32 = 63;

/// How far a protobuf key shifts its field number above the wire type.
pub const PROTO_FIELD_SHIFT: u32 = 3;

/// The wire-type bits of a protobuf key.
pub const PROTO_WIRE_MASK: u64 = 7;

/// The largest protobuf field number.
pub const PROTO_FIELD_MAX: u64 = 0x1fff_ffff;

/// The protobuf varint wire type.
pub const PROTO_VARINT: u64 = 0;

/// The protobuf 64-bit fixed wire type.
pub const PROTO_FIXED64: u64 = 1;

/// The protobuf length-delimited wire type.
pub const PROTO_BYTES: u64 = 2;

/// The protobuf 32-bit fixed wire type.
pub const PROTO_FIXED32: u64 = 5;

/// How many bytes a protobuf 64-bit fixed value occupies.
pub const PROTO_U64_BYTES: usize = 8;

/// How many bytes a protobuf 32-bit fixed value occupies.
pub const PROTO_U32_BYTES: usize = 4;

/// The empty varint accumulator and the zero field number.
pub const PROTO_ZERO: u64 = 0;

/// The first varint shift.
pub const PROTO_SHIFT_START: u32 = 0;

/// The largest tenth varint byte of a 64-bit value.
pub const PROTO_LAST_MAX: u8 = 1;

/// The continuation bit of a final varint byte.
pub const PROTO_FINAL: u8 = 0;

/// The `ModelProto.graph` field number.
pub const ONNX_MODEL_GRAPH: u32 = 7;

/// The `GraphProto.initializer` field number.
pub const ONNX_GRAPH_INITIALIZER: u32 = 5;

/// The `GraphProto.sparse_initializer` field number.
pub const ONNX_GRAPH_SPARSE: u32 = 15;

/// The `TensorProto.dims` field number.
pub const ONNX_TENSOR_DIMS: u32 = 1;

/// The `TensorProto.data_type` field number.
pub const ONNX_TENSOR_DTYPE: u32 = 2;

/// The `TensorProto.segment` field number.
pub const ONNX_TENSOR_SEGMENT: u32 = 3;

/// The `TensorProto.float_data` field number.
pub const ONNX_TENSOR_FLOAT: u32 = 4;

/// The `TensorProto.int32_data` field number.
pub const ONNX_TENSOR_INT32: u32 = 5;

/// The `TensorProto.string_data` field number.
pub const ONNX_TENSOR_STRING: u32 = 6;

/// The `TensorProto.int64_data` field number.
pub const ONNX_TENSOR_INT64: u32 = 7;

/// The `TensorProto.name` field number.
pub const ONNX_TENSOR_NAME: u32 = 8;

/// The `TensorProto.raw_data` field number.
pub const ONNX_TENSOR_RAW: u32 = 9;

/// The `TensorProto.double_data` field number.
pub const ONNX_TENSOR_DOUBLE: u32 = 10;

/// The `TensorProto.uint64_data` field number.
pub const ONNX_TENSOR_UINT64: u32 = 11;

/// The `TensorProto.external_data` field number.
pub const ONNX_TENSOR_EXTERNAL: u32 = 13;

/// The `TensorProto.data_location` field number.
pub const ONNX_TENSOR_LOCATION: u32 = 14;

/// The ONNX `FLOAT` data type.
pub const ONNX_DTYPE_F32: u64 = 1;

/// The ONNX `FLOAT16` data type.
pub const ONNX_DTYPE_F16: u64 = 10;

/// The ONNX `BFLOAT16` data type.
pub const ONNX_DTYPE_BF16: u64 = 16;

/// The `StringStringEntryProto.key` field number.
pub const ONNX_EXTERNAL_KEY: u32 = 1;

/// The `StringStringEntryProto.value` field number.
pub const ONNX_EXTERNAL_VALUE: u32 = 2;

/// The ONNX `EXTERNAL` data location.
pub const ONNX_LOCATION_EXTERNAL: u64 = 1;

/// Maximum descriptors in the allocation-free projection guest.
pub const EXAMPLE_GUEST_TENSORS: usize = 8;

/// The magic bytes a GGUF file opens with.
pub const GGUF_MAGIC: &[u8] = b"GGUF";

/// The GGUF version this crate reads.
pub const GGUF_VERSION: u32 = 3;

/// The tensor-data alignment a GGUF file declares by default.
pub const GGUF_ALIGNMENT: usize = 32;

/// The unit every declared GGUF alignment is a multiple of.
pub const GGUF_ALIGNMENT_UNIT: usize = 8;

/// The longest GGUF metadata key.
pub const GGUF_KEY_BYTES: usize = 65535;

/// The longest GGUF tensor name.
pub const GGUF_NAME_BYTES: usize = 64;

/// The largest GGUF tensor rank.
pub const GGUF_MAX_RANK: usize = 4;

/// The default bound on nested GGUF metadata arrays.
pub const GGUF_METADATA_DEPTH: usize = 16;

/// How many bytes a GGUF `u32` occupies.
pub const GGUF_U32_BYTES: usize = 4;

/// How many bytes a GGUF `u64` occupies.
pub const GGUF_U64_BYTES: usize = 8;

/// The GGUF `UINT32` metadata value type.
pub const GGUF_VALUE_U32: u32 = 4;

/// The GGUF `BOOL` metadata value type.
pub const GGUF_VALUE_BOOL: u32 = 7;

/// The largest byte a GGUF boolean value holds.
pub const GGUF_BOOL_MAX: u8 = 1;

/// The byte that pads GGUF metadata up to the tensor-data alignment.
pub const GGUF_PADDING: u8 = 0;

/// The GGUF `STRING` metadata value type.
pub const GGUF_VALUE_STRING: u32 = 8;

/// The GGUF `ARRAY` metadata value type.
pub const GGUF_VALUE_ARRAY: u32 = 9;

/// The byte width of every GGUF metadata value type, indexed by type;
/// strings and arrays carry their own lengths.
pub const GGUF_VALUE_WIDTHS: [usize; 13] =
    [1, 1, 2, 2, 4, 4, 4, 1, 0, 0, 8, 8, 8];

/// The GGML `F32` tensor type.
pub const GGUF_TYPE_F32: u32 = 0;

/// The GGML `F16` tensor type.
pub const GGUF_TYPE_F16: u32 = 1;

/// The GGML `BF16` tensor type.
pub const GGUF_TYPE_BF16: u32 = 30;

/// The GGML `Q4_0` tensor type.
pub const GGUF_TYPE_Q4_0: u32 = 2;

/// The GGML `Q8_0` tensor type.
pub const GGUF_TYPE_Q8_0: u32 = 8;

/// The quantization version the GGML block types read.
pub const GGUF_QUANTIZATION_VERSION: u32 = 2;

/// Allocation-free Hugging Face Qwen3 name construction.
pub const MODEL_NAME_BYTES: usize = 128;

/// The fill byte of an unwritten name buffer.
pub const MODEL_NAME_FILL: u8 = 0;

/// The prefix every Qwen3 decoder layer tensor name opens with.
pub const QWEN_LAYER_PREFIX: &str = "model.layers.";

/// The layer-local tensor names of one Qwen3 decoder layer.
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

/// How many bytes the byte-level alphabet spells.
pub const TOKEN_BYTE_COUNT: u32 = 256;

/// The step from one alphabet scalar to the next.
pub const TOKEN_STEP: u32 = 1;

/// The chat template's assistant role name.
pub const CHAT_ASSISTANT: &str = "assistant";

/// The chat template's system role name.
pub const CHAT_SYSTEM: &str = "system";

/// The chat template's user role name.
pub const CHAT_USER: &str = "user";

/// The line break the chat template writes.
pub const CHAT_NEWLINE: &str = "\n";

/// The blank line the chat template writes between blocks.
pub const CHAT_PARAGRAPH: &str = "\n\n";

/// The line break the chat template trims.
pub const CHAT_NEWLINE_CHAR: char = '\n';

/// The reasoning text of a message whose reasoning is empty.
pub const CHAT_EMPTY: &str = "";

/// The Qwen3 normalization epsilon.
pub const QWEN_RMS_EPSILON: f32 = 0.000001;

/// The Qwen3 unscaled rotary base.
pub const QWEN_ROPE_BASE: f32 = 1_000_000.0;

/// The Qwen3-0.6B model width.
pub const QWEN_SMALL_WIDTH: usize = 1024;

/// The Qwen3-0.6B feed-forward width.
pub const QWEN_SMALL_HIDDEN: usize = 3072;

/// The Qwen3-0.6B query head count.
pub const QWEN_SMALL_QUERIES: usize = 16;

/// The Qwen3-0.6B key-value head count.
pub const QWEN_SMALL_KEYS: usize = 8;

/// The Qwen3-0.6B head width.
pub const QWEN_SMALL_HEAD: usize = 128;

/// The Qwen3-0.6B decoder layer count.
pub const QWEN_SMALL_LAYERS: usize = 28;

/// The Qwen3-0.6B vocabulary size.
pub const QWEN_SMALL_VOCABULARY: usize = 151936;

/// The Qwen3 `<|im_start|>` token.
pub const QWEN_IM_START: usize = 151644;

/// The Qwen3 `<|im_end|>` token.
pub const QWEN_IM_END: usize = 151645;

/// The Qwen3 `<think>` token.
pub const QWEN_THINK_START: usize = 151667;

/// The Qwen3 `</think>` token.
pub const QWEN_THINK_END: usize = 151668;

/// The text spelling of the Qwen3 `<think>` token.
pub const QWEN_THINK_OPEN: &str = "<think>";

/// The text spelling of the Qwen3 `</think>` token.
pub const QWEN_THINK_CLOSE: &str = "</think>";

/// The text that opens a Qwen3 tool response message.
pub const QWEN_TOOL_RESPONSE_OPEN: &str = "<tool_response>";

/// The text that closes a Qwen3 tool response message.
pub const QWEN_TOOL_RESPONSE_CLOSE: &str = "</tool_response>";

/// The first axis, offset, or empty element count.
pub const ZERO: usize = 0;

/// Scalar cardinality and unit stride.
pub const ONE: usize = 1;

/// Matrix rank and contraction axis count.
pub const MATRIX_RANK: usize = 2;

/// The empty count of a 32-bit word.
pub const U32_ZERO: u32 = 0;

/// The binary32 zero a norm vector starts from.
pub const F32_ZERO: f32 = 0.0;
