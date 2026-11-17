//! The bounds of the log files of the controller.

/// The bytes one log file holds at most: 64 KiB, far below 1 MiB.
pub(super) const LIMIT: u64 = 65_536;

/// The lines the pipe of the log owner holds at once (the worker pipe of
/// wasm-direct-core `thread::pool` holds 64 signals).
pub(super) const QUEUE: i32 = 64;

/// The suffix of the name of a log file after the start millisecond of its
/// controller.
pub(super) const SUFFIX: &str = ".log";
