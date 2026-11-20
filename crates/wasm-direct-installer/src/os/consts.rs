/// The answer of a call of an interface that the object lacks
/// (E_NOINTERFACE).
pub(super) const E_NOINTERFACE: i32 = 0x8000_4002_u32.cast_signed();

/// The fault of an overlapped write that ends later (ERROR_IO_PENDING).
pub(super) const ERROR_IO_PENDING: u32 = 997;

/// The bit of an event handle that keeps the completion of an overlapped
/// work off the completion port of its handle.
pub(super) const OFF_PORT: usize = 1;

/// The answer of a call that succeeds (S_OK).
pub(super) const S_OK: i32 = 0;

/// The wait of an event without a limit (INFINITE).
pub(super) const WITHOUT_LIMIT: u32 = u32::MAX;
