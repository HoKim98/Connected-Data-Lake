//! The constants of the resident.

/// The engine library beside the executable of the resident, the name the
/// packaging of Windows gives the file of the engine row of its source
/// manifest (`<kind><extension>`).
pub(super) const ENGINE: &str = "wasm-direct-controller-engine.dll";

/// The name of the export of the engine library.
pub(super) const NAME: &str = "engine";

/// The namespace of the export of the engine library.
pub(super) const NAMESPACE: &str = "controller";

/// The stack of the thread of an engine that follows, the stack the link of
/// the executable gives its main thread (`/STACK:8388608`): the thread of
/// the default 2 MiB overflowed in engine B of the swap w5 (DataPond-VM,
/// 19:50:52Z, exception 0xc00000fd).
pub(super) const STACK: usize = 8 << 20;

/// Treats the stack size passed to CreateThread as a reservation.
pub(super) const STACK_RESERVATION: u32 = 0x0001_0000;
