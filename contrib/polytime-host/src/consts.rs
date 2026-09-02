//! Every constant this crate defines.
//!
//! The core host ABI is a numeric contract: a guest names an import by its
//! [`Id`] discriminant, so the set of ids the gateway is willing to answer is
//! data rather than code. Keeping that set here means the inventory can be
//! read without reading the dispatch that consumes it.

use polytime_runtime::polyasm::polyasm_format::syscall::Id;

/// The complete non-transport core import inventory.
///
/// Transport calls use [`Host::syscall`] and are intentionally absent. A
/// provider cannot make those calls appear as portable core calls.
pub(crate) const CORE_IDS: &[Id] = &[
    Id::RuntimeAbort,
    Id::RuntimeWake,
    Id::RuntimeCurrentWake,
    Id::RuntimeCurrentId,
    Id::PipePreadRaw,
    Id::PipePwriteRaw,
    Id::PipeCopyPiped,
    Id::PipeClose,
    Id::PipeGetMaxPipeSize,
    Id::PipeGetPipeSize,
    Id::PipeReadRaw,
    Id::PipeWriteRaw,
    Id::SocketRecvRaw,
    Id::SocketSendRaw,
    Id::SocketAcceptMultishotRaw,
    Id::SocketBindTcpRaw,
    Id::SocketConnectTcpRaw,
    Id::SocketListen,
    Id::FilesystemOpenFileRaw,
    Id::FilesystemOpenFileWithStatxRaw,
    Id::FilesystemStatxRaw,
    Id::FilesystemMkdirRaw,
    Id::FilesystemUnlinkRaw,
    Id::FilesystemFsync,
    Id::FilesystemRmdirRaw,
    Id::FilesystemStreamListdirRaw,
    Id::ClockWallClockNowRaw,
    Id::ClockFillRandomRaw,
    Id::EpipeRunHostRaw,
    Id::EpipeSpawnRaw,
];
