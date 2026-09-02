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

/// A stable host operation embedded directly in PolyASM/native instructions.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Id {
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

impl Id {
    /// Encodes this identity back to its registered numeric syscall ID.
    ///
    /// The inverse of [`Self::from_byte`], written as its own table rather
    /// than read off the `repr` so the two directions are checked against each
    /// other by `ids_and_names_are_unique_and_bidirectional` instead of by the
    /// reader. A number that reaches the wire is the encoding, so it is named
    /// once in each direction and nowhere else.
    #[inline]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::EdmaRead => 0,
            Self::EdmaWrite => 1,
            Self::EpipeReceive => 2,
            Self::EpipeSend => 3,
            Self::RuntimeAbort => 16,
            Self::RuntimeWake => 17,
            Self::RuntimeCurrentWake => 18,
            Self::RuntimeCurrentId => 19,
            Self::PipePreadRaw => 32,
            Self::PipePwriteRaw => 33,
            Self::PipeCopyPiped => 34,
            Self::PipeClose => 35,
            Self::PipeGetMaxPipeSize => 36,
            Self::PipeGetPipeSize => 37,
            Self::PipeReadRaw => 38,
            Self::PipeWriteRaw => 39,
            Self::SocketRecvRaw => 48,
            Self::SocketSendRaw => 49,
            Self::SocketAcceptMultishotRaw => 50,
            Self::SocketBindTcpRaw => 51,
            Self::SocketConnectTcpRaw => 52,
            Self::SocketListen => 53,
            Self::FilesystemOpenFileRaw => 64,
            Self::FilesystemOpenFileWithStatxRaw => 65,
            Self::FilesystemStatxRaw => 66,
            Self::FilesystemMkdirRaw => 67,
            Self::FilesystemUnlinkRaw => 68,
            Self::FilesystemFsync => 69,
            Self::FilesystemRmdirRaw => 70,
            Self::FilesystemStreamListdirRaw => 80,
            Self::ClockWallClockNowRaw => 96,
            Self::TimeSleepRaw => 98,
            Self::ClockFillRandomRaw => 97,
            Self::EpipeRunHostRaw => 112,
            Self::EpipeHostSubmit => 113,
            Self::EpipeSpawnRaw => 114,
        }
    }

    /// Decodes a registered numeric syscall ID.
    #[inline]
    pub const fn from_byte(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::EdmaRead,
            1 => Self::EdmaWrite,
            2 => Self::EpipeReceive,
            3 => Self::EpipeSend,
            16 => Self::RuntimeAbort,
            17 => Self::RuntimeWake,
            18 => Self::RuntimeCurrentWake,
            19 => Self::RuntimeCurrentId,
            32 => Self::PipePreadRaw,
            33 => Self::PipePwriteRaw,
            34 => Self::PipeCopyPiped,
            35 => Self::PipeClose,
            36 => Self::PipeGetMaxPipeSize,
            37 => Self::PipeGetPipeSize,
            38 => Self::PipeReadRaw,
            39 => Self::PipeWriteRaw,
            48 => Self::SocketRecvRaw,
            49 => Self::SocketSendRaw,
            50 => Self::SocketAcceptMultishotRaw,
            51 => Self::SocketBindTcpRaw,
            52 => Self::SocketConnectTcpRaw,
            53 => Self::SocketListen,
            64 => Self::FilesystemOpenFileRaw,
            65 => Self::FilesystemOpenFileWithStatxRaw,
            66 => Self::FilesystemStatxRaw,
            67 => Self::FilesystemMkdirRaw,
            68 => Self::FilesystemUnlinkRaw,
            69 => Self::FilesystemFsync,
            70 => Self::FilesystemRmdirRaw,
            80 => Self::FilesystemStreamListdirRaw,
            96 => Self::ClockWallClockNowRaw,
            98 => Self::TimeSleepRaw,
            97 => Self::ClockFillRandomRaw,
            112 => Self::EpipeRunHostRaw,
            113 => Self::EpipeHostSubmit,
            114 => Self::EpipeSpawnRaw,
            _ => return None,
        })
    }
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

/// Checks a public executable ABI without exposing compiler-private ABI types.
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

/// One-way ABI equality for the compiler-private Cranelift interchange.
#[doc(hidden)]
#[cfg(any(feature = "compiler-private", test))]
pub fn matches_compiler_private(
    descriptor: &Descriptor,
    params: &[crate::compiler_private::AbiParam],
    returns: &[crate::compiler_private::AbiParam],
) -> bool {
    params.len() == descriptor.params().len()
        && returns.len() == descriptor.returns().len()
        && params
            .iter()
            .zip(descriptor.params())
            .all(private_param_matches)
        && returns
            .iter()
            .zip(descriptor.returns())
            .all(private_param_matches)
}

#[cfg(any(feature = "compiler-private", test))]
fn private_param_matches(
    pair: (&crate::compiler_private::AbiParam, &AbiParam),
) -> bool {
    use crate::{
        compiler_private::{
            AbiExtension as PrivateExtension, AbiPurpose as PrivatePurpose,
            AbiType as PrivateType,
        },
        executable::{Extension, Purpose, ScalarType},
    };

    let (private, public) = pair;
    let ty = match private.ty() {
        PrivateType::I8 => ScalarType::I8,
        PrivateType::I16 => ScalarType::I16,
        PrivateType::I32 => ScalarType::I32,
        PrivateType::I64 => ScalarType::I64,
        PrivateType::I128 => ScalarType::I128,
        PrivateType::F16 => ScalarType::F16,
        PrivateType::F32 => ScalarType::F32,
        PrivateType::F64 => ScalarType::F64,
        PrivateType::F128 => ScalarType::F128,
    };
    let extension = match private.extension() {
        PrivateExtension::None => Extension::None,
        PrivateExtension::Unsigned => Extension::Unsigned,
        PrivateExtension::Signed => Extension::Signed,
    };
    let purpose = match private.purpose() {
        PrivatePurpose::Normal => Purpose::Normal,
        PrivatePurpose::StructArgument => Purpose::StructArgument,
        PrivatePurpose::StructReturn => Purpose::StructReturn,
        PrivatePurpose::VmContext => Purpose::VmContext,
    };
    *public == AbiParam::new(ty, extension, purpose, private.struct_size())
}

/// Resolves audit names during compilation only.
///
/// Runtime loaders and dispatchers must use [`by_id`] and must never call this
/// function to resolve an artifact.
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

    #[test]
    #[cfg(any(feature = "compiler-private", test))]
    fn compiler_private_abi_is_only_a_one_way_match() {
        use crate::compiler_private::{AbiParam as PrivateParam, AbiType};

        let descriptor = by_id(Id::RuntimeWake.to_byte()).unwrap();
        assert!(matches_compiler_private(
            descriptor,
            &[PrivateParam::normal(AbiType::I32)],
            &[],
        ));
        assert!(!matches_compiler_private(
            descriptor,
            &[PrivateParam::normal(AbiType::F32)],
            &[],
        ));
    }

    #[test]
    fn production_socket_abis_match_public_and_private_exactly() {
        use crate::compiler_private::{AbiParam as PrivateParam, AbiType};

        let private_i32 = PrivateParam::normal(AbiType::I32);
        let private_i64 = PrivateParam::normal(AbiType::I64);
        for (id, public, private) in [
            (
                Id::SocketAcceptMultishotRaw,
                RET_FD,
                &[private_i32, private_i32][..],
            ),
            (
                Id::SocketBindTcpRaw,
                RET_ADDR,
                &[private_i32, private_i64][..],
            ),
            (
                Id::SocketConnectTcpRaw,
                RET_ADDR,
                &[private_i32, private_i64][..],
            ),
            (
                Id::SocketListen,
                RET_FD_BACKLOG,
                &[private_i32, private_i32, private_i32][..],
            ),
        ] {
            assert!(matches_executable(id.to_byte(), public, I32_RESULT));
            assert!(matches_compiler_private(
                by_id(id.to_byte()).unwrap(),
                private,
                &[private_i32],
            ));
        }
        assert!(!matches_executable(
            Id::SocketBindTcpRaw.to_byte(),
            RET_FD,
            I32_RESULT,
        ));
        assert!(!matches_compiler_private(
            by_id(Id::SocketConnectTcpRaw.to_byte()).unwrap(),
            &[private_i32, private_i32],
            &[private_i32],
        ));
    }

    /// Refuses an import the table gained and the inventory did not.
    ///
    /// The inventory is derived from [`DESCRIPTORS`] and checked against
    /// [`PRODUCTION_WASM_DIRECT_IMPORTS`], which a person has to edit by
    /// hand. That is the point: this test exists to catch a widening of the
    /// guest's production import surface that nobody meant, so the thing it
    /// compares against must be something no one can satisfy without saying
    /// what they added. It used to compare a count, which anyone could
    /// satisfy by raising the number.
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
