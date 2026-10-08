//! Every constant this crate defines.

pub(crate) mod asr {
    /// The ring length in chunks a recognizer takes by default.
    pub(crate) const DEFAULT_BUF_SIZE: u64 = 14 * 4;
    /// The samples one chunk holds by default.
    pub(crate) const DEFAULT_CHUNK_SIZE: u64 = 4096;
    /// The milliseconds a trailing segment waits for by default before the
    /// recognizer reports it.
    pub(crate) const DEFAULT_MIN_SEGMENT_MS: i64 = 500;
    /// The sample rate whisper takes.
    pub(crate) const DEFAULT_SAMPLE_RATE: u64 = 16_000;
    /// The model file a builder loads by default.
    pub(crate) const DEFAULT_WHISPER_MODEL_PATH: &str = "ggml-large-v3.bin";
    /// The device name that picks the CPU.
    pub(crate) const PREFIX_CPU: &str = "cpu";
    /// The prefix of a device name that picks a GPU by its index.
    pub(crate) const PREFIX_GPU: &str = "gpu:";
}

pub(crate) mod segment {
    /// The milliseconds one whisper timestamp unit spans.
    pub(crate) const TIMESTAMP_UNIT_MS: i64 = 10;
    /// The widest drift, in milliseconds, at either end of two words of the
    /// same text that still count as one word.
    pub(crate) const WORD_TOLERANCE_MS: u64 = 1_000;
}
