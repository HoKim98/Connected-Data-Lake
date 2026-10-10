//! Every constant this crate defines.

/// The batch sizes every bench operation runs at.
pub(crate) const BATCH_SIZES: [u16; 5] = [1, 32, 64, 128, 256];

/// Seconds each bench case runs by default.
pub(crate) const DEFAULT_DURATION_SEC: u64 = 1;

/// The namespace the bench reads and writes by default.
pub(crate) const DEFAULT_NSID: u32 = 1;

/// The depth of every queue pair the bench creates by default.
pub(crate) const DEFAULT_QUEUE_SIZE: u16 = 1_024;

/// The bytes the first block write carries.
pub(crate) const GREETING: &[u8] = b"hello world!";
