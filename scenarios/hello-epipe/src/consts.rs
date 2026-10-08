//! Every constant this crate defines.

use wasm_direct_core::epipe::EPipeEntry;

/// The summands of `bench-add`.
pub(crate) const ADD_COUNT: u64 = 1000000;

/// The sum `bench-add` reaches.
pub(crate) const ADD_SUM: u64 = (ADD_COUNT * (ADD_COUNT - 1)) / 2;

/// The BlueGene/L supercomputer log of loghub.
pub(crate) const BGL: &str = "BGL.log";

/// The BlueGene/L lines before the binary memory dump the log embeds.
pub(crate) const BGL_CLEAN: &str = "BGL_clean.log";

/// The pattern the clean BlueGene/L scenarios filter.
pub(crate) const BGL_CLEAN_PATTERN: &str = "exited abnormally";

/// The chunks of one buffer pool.
pub(crate) const BUFFER_QUEUE_SIZE: usize = 32;

/// The bytes `bench-copy` copies.
pub(crate) const COPY_CAPACITY: usize = 1024 * 1024; // 1MiB

/// The source `bench-copy` copies.
pub(crate) const COPY_SOURCE: &[u8; COPY_CAPACITY] = &[42; COPY_CAPACITY];

/// The dataset directory the build names through `DATASET_DIR`.
pub(crate) const DATASET_DIR: &str = match option_env!("DATASET_DIR") {
    Some(directory) => directory,
    None => "data",
};

/// The bytes of the element queue ring.
pub(crate) const ELEMENT_QUEUE_BUFFER_SIZE: usize =
    ELEMENT_QUEUE_SIZE * size_of::<EPipeEntry>();

/// The entries of the element queue ring.
pub(crate) const ELEMENT_QUEUE_SIZE: usize = (8 * 5_usize).next_power_of_two();

/// The pattern the Thunderbird and BlueGene/L scenarios filter.
pub(crate) const ERROR_PATTERN: &str = "ERROR";

/// The SHA-256 sum the build names through `LOG_DATASET_EXPECTED`, which the
/// Thunderbird pipelines check.
pub(crate) const EXPECTED: &str = match option_env!("LOG_DATASET_EXPECTED") {
    Some(sum) => sum,
    None => "",
};

/// The SHA-256 sum of the filtered Thunderbird log the guest `sha256sum`
/// checks.
pub(crate) const SHA256SUM_ARGS: &str =
    "expect='af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58'";

/// The Thunderbird supercomputer log of loghub.
pub(crate) const THUNDERBIRD: &str = "Thunderbird.log";
