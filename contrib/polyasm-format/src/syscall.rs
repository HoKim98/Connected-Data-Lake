//! Closed numeric eDMA/ePipe and wasm-direct syscall namespace.

use crate::{
    consts::{
        EIGHT_EPIPE_SPAWN, EIGHT_I64, FOUR_I64, I32_RESULT, I64_RESULT, NONE,
        ONE_I32, RET, RET_ADDR, RET_EPIPE_COMMAND, RET_FD, RET_FD_BACKLOG,
        RET_PATH, RET_PATH_MODE_RECURSIVE, RET_PATH_OPTIONS, RET_PIPE_COPY,
        RET_PIPE_READ, RET_PIPE_SEQUENTIAL, RET_PIPE_WRITE, RET_RANDOM_FILL,
        RET_SLEEP, RET_SOCKET_READ, RET_SOCKET_WRITE, THREE_I64,
    },
    executable::AbiParam,
};

crate::stable_enum! {
    /// A stable host operation embedded directly in PolyASM/native
    /// instructions.
    ///
    /// The numbers are the wire, so they are written once here and every
    /// direction is generated from this one list. Stating them again in a
    /// decoding `match` and a third time in an encoding one is how a
    /// renumbered operation reaches the host as its neighbour: three
    /// statements agree until one of them is edited alone.
    ///
    /// The ranges are deliberate. Zero names the eDMA and ePipe primitives,
    /// sixteen the runtime, thirty-two the pipes, forty-eight the sockets,
    /// sixty-four the filesystem, ninety-six the clock, and one hundred and
    /// twelve the ePipe host. A gap inside a range is room the range keeps
    /// for the operations it will name.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Id: u8 {
        EdmaRead = 0,
        EdmaWrite = 1,
        EpipeReceive = 2,
        EpipeSend = 3,
        RuntimeAbort = 16,
        RuntimeWake = 17,
        RuntimeCurrentWake = 18,
        RuntimeCurrentId = 19,
        PipePreadRaw = 32,
        PipePwriteRaw = 33,
        PipeCopyPiped = 34,
        PipeClose = 35,
        PipeGetMaxPipeSize = 36,
        PipeGetPipeSize = 37,
        PipeReadRaw = 38,
        PipeWriteRaw = 39,
        SocketRecvRaw = 48,
        SocketSendRaw = 49,
        SocketAcceptMultishotRaw = 50,
        SocketBindTcpRaw = 51,
        SocketConnectTcpRaw = 52,
        SocketListen = 53,
        FilesystemOpenFileRaw = 64,
        FilesystemOpenFileWithStatxRaw = 65,
        FilesystemStatxRaw = 66,
        FilesystemMkdirRaw = 67,
        FilesystemUnlinkRaw = 68,
        FilesystemFsync = 69,
        FilesystemRmdirRaw = 70,
        FilesystemStreamListdirRaw = 80,
        TimeSleepRaw = 98,
        ClockWallClockNowRaw = 96,
        ClockFillRandomRaw = 97,
        EpipeRunHostRaw = 112,
        EpipeHostSubmit = 113,
        EpipeSpawnRaw = 114,
    }
    from_byte(u8), "Decodes a registered numeric syscall ID.",
    to_byte() -> u8, "Encodes this identity back to its registered ID."
}

/// Canonical audit name and typed signature for one numeric syscall.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    id: Id,
    name: &'static str,
    params: &'static [AbiParam],
    returns: &'static [AbiParam],
    pointers: u16,
}

impl Descriptor {
    /// Returns the stable numeric ID used by executable code.
    #[inline]
    pub const fn id(self) -> Id {
        self.id
    }

    /// Returns the compile-time and audit-only symbol name.
    #[inline]
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// Returns canonical PolyASM ABI parameters.
    #[inline]
    pub const fn params(self) -> &'static [AbiParam] {
        self.params
    }

    /// Returns canonical PolyASM ABI results.
    #[inline]
    pub const fn returns(self) -> &'static [AbiParam] {
        self.returns
    }

    /// Returns whether one parameter carries a guest linear offset.
    #[inline]
    pub const fn is_pointer(self, index: usize) -> bool {
        index < 16 && self.pointers & (1 << index) != 0
    }
}

macro_rules! descriptors {
    ($($id:ident, $name:literal, $params:ident, $returns:ident, $pointers:expr;)+) => {
        /// Complete closed syscall table in numeric-ID order.
        pub const DESCRIPTORS: &[Descriptor] = &[
            $(Descriptor {
                id: Id::$id,
                name: $name,
                params: $params,
                returns: $returns,
                pointers: $pointers,
            },)+
        ];
    };
}

descriptors! {
    EdmaRead, "polyasm::edma::read", FOUR_I64, I64_RESULT, 0b0;
    EdmaWrite, "polyasm::edma::write", FOUR_I64, I64_RESULT, 0b0;
    EpipeReceive, "polyasm::epipe::receive", THREE_I64, I64_RESULT, 0b0;
    EpipeSend, "polyasm::epipe::send", THREE_I64, I64_RESULT, 0b0;
    RuntimeAbort, "wasm-direct::runtime::abort", ONE_I32, NONE, 0b0;
    RuntimeWake, "wasm-direct::runtime::wake", ONE_I32, NONE, 0b0;
    RuntimeCurrentWake, "wasm-direct::runtime::current::wake", NONE, NONE, 0b0;
    RuntimeCurrentId, "wasm-direct::runtime::current::id", NONE, I32_RESULT, 0b0;
    PipePreadRaw, "wasm-direct::interface::pipe::pread-raw", RET_PIPE_READ, I32_RESULT, 0b1001;
    PipePwriteRaw, "wasm-direct::interface::pipe::pwrite-raw", RET_PIPE_WRITE, I32_RESULT, 0b11;
    PipeCopyPiped, "wasm-direct::interface::pipe::copy-piped", RET_PIPE_COPY, I32_RESULT, 0b1;
    PipeClose, "wasm-direct::interface::pipe::close", RET_FD, I32_RESULT, 0b1;
    PipeGetMaxPipeSize, "wasm-direct::interface::pipe::get-max-pipe-size", RET, I32_RESULT, 0b1;
    PipeGetPipeSize, "wasm-direct::interface::pipe::get-pipe-size", RET_FD, I32_RESULT, 0b1;
    PipeReadRaw, "wasm-direct::interface::pipe::read-raw", RET_PIPE_SEQUENTIAL, I32_RESULT, 0b101;
    PipeWriteRaw, "wasm-direct::interface::pipe::write-raw", RET_PIPE_SEQUENTIAL, I32_RESULT, 0b11;
    SocketRecvRaw, "wasm-direct::interface::socket::recv-raw", RET_SOCKET_READ, I32_RESULT, 0b101;
    SocketSendRaw, "wasm-direct::interface::socket::send-raw", RET_SOCKET_WRITE, I32_RESULT, 0b11;
    SocketAcceptMultishotRaw, "wasm-direct::interface::socket-stream::accept-multishot-raw", RET_FD, I32_RESULT, 0b1;
    SocketBindTcpRaw, "wasm-direct::interface::socket::bind-tcp-raw", RET_ADDR, I32_RESULT, 0b1;
    SocketConnectTcpRaw, "wasm-direct::interface::socket::connect-tcp-raw", RET_ADDR, I32_RESULT, 0b1;
    SocketListen, "wasm-direct::interface::socket::listen", RET_FD_BACKLOG, I32_RESULT, 0b1;
    FilesystemOpenFileRaw, "wasm-direct::interface::filesystem::open-file-raw", RET_PATH_OPTIONS, I32_RESULT, 0b11;
    FilesystemOpenFileWithStatxRaw, "wasm-direct::interface::filesystem::open-file-with-statx-raw", RET_PATH_OPTIONS, I32_RESULT, 0b11;
    FilesystemStatxRaw, "wasm-direct::interface::filesystem::statx-raw", RET_PATH, I32_RESULT, 0b11;
    FilesystemMkdirRaw, "wasm-direct::interface::filesystem::mkdir-raw", RET_PATH_MODE_RECURSIVE, I32_RESULT, 0b11;
    FilesystemUnlinkRaw, "wasm-direct::interface::filesystem::unlink-raw", RET_PATH, I32_RESULT, 0b11;
    FilesystemFsync, "wasm-direct::interface::filesystem::fsync", RET_FD, I32_RESULT, 0b1;
    FilesystemRmdirRaw, "wasm-direct::interface::filesystem::rmdir-raw", RET_PATH, I32_RESULT, 0b11;
    FilesystemStreamListdirRaw, "wasm-direct::interface::filesystem-stream::listdir-raw", RET_PATH, I32_RESULT, 0b11;
    ClockWallClockNowRaw, "wasm-direct::interface::clock::wall-clock-now-raw", RET, I32_RESULT, 0b1;
    TimeSleepRaw, "wasm-direct::interface::time::sleep-raw", RET_SLEEP, I32_RESULT, 0b1;
    ClockFillRandomRaw, "wasm-direct::interface::clock::fill-random-raw", RET_RANDOM_FILL, I32_RESULT, 0b11;
    EpipeRunHostRaw, "wasm-direct::interface::e-pipe::run-host-raw", RET_EPIPE_COMMAND, I32_RESULT, 0b11;
    EpipeHostSubmit, "epipe_host::submit", EIGHT_I64, I64_RESULT, 0b0;
    EpipeSpawnRaw, "wasm-direct::interface::e-pipe::spawn-raw", EIGHT_EPIPE_SPAWN, I32_RESULT, 0b11101011;
}

/// Returns a descriptor by execution-authoritative numeric ID.
#[inline]
pub fn by_id(id: u8) -> Option<&'static Descriptor> {
    let id = Id::from_byte(id)?;
    DESCRIPTORS.iter().find(|descriptor| descriptor.id == id)
}

/// Answers whether one call's signature is exactly the one the table declares.
///
/// The check a verifier runs before it grants a body the syscall's number:
/// the numeric id names the contract and this is what holds a caller to it,
/// so a body that spelled the right id with the wrong arguments is refused
/// here, well before the host boundary.
pub fn matches_executable(
    id: u8,
    params: &[AbiParam],
    returns: &[AbiParam],
) -> bool {
    let Some(descriptor) = by_id(id) else {
        return false;
    };
    params == descriptor.params() && returns == descriptor.returns()
}

/// Returns a descriptor by its compile-time and audit-only symbol name.
///
/// A name is not execution authority: the numeric [`Id`] is, and
/// [`by_id`] is the lookup a decoder uses. This one exists for the frontends,
/// which see a called symbol before anything has assigned it a number.
#[inline]
pub fn compiler_by_name(name: &str) -> Option<&'static Descriptor> {
    DESCRIPTORS
        .iter()
        .find(|descriptor| descriptor.name == name)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::consts::{
        PRODUCTION_WASM_DIRECT_IMPORTS, PRODUCTION_WASM_DIRECT_PREFIX,
    };

    #[test]
    fn ids_and_names_are_unique_and_bidirectional() {
        for (index, descriptor) in DESCRIPTORS.iter().enumerate() {
            assert_eq!(by_id(descriptor.id.to_byte()), Some(descriptor));
            assert_eq!(compiler_by_name(descriptor.name), Some(descriptor));
            assert!(
                DESCRIPTORS[..index]
                    .iter()
                    .all(|previous| previous.id != descriptor.id
                        && previous.name != descriptor.name)
            );
        }
    }

    #[test]
    fn unknown_ids_and_names_fail_closed() {
        assert_eq!(by_id(255), None);
        assert_eq!(compiler_by_name("unknown"), None);
    }

    /// Refuses an import the table gained and the inventory did not.
    ///
    /// The inventory is derived from [`DESCRIPTORS`] and checked against
    /// [`PRODUCTION_WASM_DIRECT_IMPORTS`], which a person has to edit by
    /// hand. That is the point: this test exists to catch a widening of the
    /// guest's production import surface that nobody meant, so the thing it
    /// compares against must be something no one can satisfy without saying
    /// what they added. A comparison against a count stood here once, and
    /// anyone could satisfy that by raising the number.
    ///
    /// Both directions are checked and each names the offending import, so a
    /// failure says which descriptor moved rather than that two numbers
    /// differ.
    #[test]
    fn production_wasm_direct_import_inventory_is_exhaustive() {
        let declared: Vec<&str> = DESCRIPTORS
            .iter()
            .map(|descriptor| descriptor.name())
            .filter(|name| name.starts_with(PRODUCTION_WASM_DIRECT_PREFIX))
            .collect();
        let added: Vec<&str> = declared
            .iter()
            .copied()
            .filter(|name| !PRODUCTION_WASM_DIRECT_IMPORTS.contains(name))
            .collect();
        assert!(
            added.is_empty(),
            "{added:?} widens the guest's import surface and is not in the \
             inventory; add it there deliberately or take it out of the table"
        );
        let dropped: Vec<&str> = PRODUCTION_WASM_DIRECT_IMPORTS
            .iter()
            .copied()
            .filter(|name| !declared.contains(name))
            .collect();
        assert!(
            dropped.is_empty(),
            "{dropped:?} is in the inventory and no longer in the table"
        );
        assert_eq!(
            declared, PRODUCTION_WASM_DIRECT_IMPORTS,
            "the inventory is written in the table's own order"
        );
        assert!(
            PRODUCTION_WASM_DIRECT_IMPORTS
                .iter()
                .all(|name| compiler_by_name(name).is_some())
        );
    }
}
