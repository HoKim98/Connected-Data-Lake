//! Every constant this crate defines.

/// Model name the guest answers to.
pub(crate) const MODEL: &str = "furiosa-ai/Qwen2.5-0.5B-Instruct";

/// Most chat messages one request carries.
pub(crate) const MESSAGES: usize = 32;

/// Largest request body in bytes.
pub(crate) const REQUEST_BYTES: usize = 65536;

/// Most tokens one generation holds in its cache.
pub(crate) const GENERATION_CAPACITY: usize = 4096;

/// Generated tokens when the request names no limit.
pub(crate) const DEFAULT_MAX_TOKENS: usize = 256;

/// Random bytes of one completion id.
pub(crate) const ID_BYTES: usize = 16;

/// Constants of [`crate::model`].
pub(crate) mod model {

    /// Directory holding the model files.
    pub(crate) const DIRECTORY: &str =
        "/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct";

    /// Safetensors file of the weights, relative to the model directory.
    pub(crate) const WEIGHTS_FILE: &str = "params-Qwen2.5-0.5B-Instruct-qwen2-24L-W16A16KV16-shard_size=5000000000-468ddb3c2472c3443ecb71e0f86cd692c5ac3b1ba5fed525c8585fa6004f8db1.safetensors/model.safetensors";

    /// Model configuration file, relative to the model directory.
    pub(crate) const CONFIG_FILE: &str = "config.json";

    /// `torch.finfo(torch.bfloat16).min`.
    pub(crate) const BF16_MIN: f64 = -3.3895313892515355e38;
}

/// Constants of [`crate::tokenizer`].
pub(crate) mod tokenizer {

    /// Compact byte BPE table, relative to the model directory.
    pub(crate) const COMPACT_FILE: &str = "tokenizer-polytime-bpe.bin";

    /// Exact size of the compact table in bytes.
    pub(crate) const COMPACT_BYTES: u64 = 4_612_381;

    /// Ordinary tokens of the vocabulary.
    pub(crate) const ORDINARY: usize = 151_643;

    /// Merge rules of the byte BPE.
    pub(crate) const MERGES: usize = 151_387;

    /// Header bytes of the compact table.
    pub(crate) const HEADER: usize = 52;

    /// Offset of the 256 initial byte tokens.
    pub(crate) const INITIAL: usize = HEADER;

    /// Offset of the piece descriptors, eight bytes per token.
    pub(crate) const PIECES: usize = INITIAL + 256 * 4;

    /// Offset of the merge ranks, sixteen bytes per merge.
    pub(crate) const RANKS: usize = PIECES + ORDINARY * 8;

    /// Offset of the piece byte pool.
    pub(crate) const POOL: usize = RANKS + MERGES * 16;

    /// SHA-256 of the published tokenizer JSON the table derives from.
    pub(crate) const JSON_SHA: [u8; 32] = [
        0x3f, 0xd1, 0x69, 0x73, 0x1d, 0x2c, 0xbd, 0xe9, 0x5e, 0x10, 0xbf, 0x35,
        0x6d, 0x66, 0xd5, 0x99, 0x7f, 0xd8, 0x85, 0xdd, 0x8d, 0xbb, 0x6f, 0xb4,
        0x68, 0x4d, 0xa3, 0xf2, 0x3b, 0x25, 0x85, 0xd8,
    ];

    /// Pre-tokenizer split pattern of the published tokenizer.
    pub(crate) const SPLIT: &str = r"(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+";

    /// Special tokens, numbered after the ordinary ones.
    pub(crate) const SPECIALS: [&str; 22] = [
        "<|endoftext|>",
        "<|im_start|>",
        "<|im_end|>",
        "<|object_ref_start|>",
        "<|object_ref_end|>",
        "<|box_start|>",
        "<|box_end|>",
        "<|quad_start|>",
        "<|quad_end|>",
        "<|vision_start|>",
        "<|vision_end|>",
        "<|vision_pad|>",
        "<|image_pad|>",
        "<|video_pad|>",
        "<tool_call>",
        "</tool_call>",
        "<|fim_prefix|>",
        "<|fim_middle|>",
        "<|fim_suffix|>",
        "<|fim_pad|>",
        "<|repo_name|>",
        "<|file_sep|>",
    ];
}
