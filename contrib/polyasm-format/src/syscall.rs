//! Closed numeric eDMA/ePipe and wasm-direct syscall namespace.

use crate::executable::{AbiParam, Extension, Purpose, ScalarType};

const I8_U: AbiParam =
    AbiParam::new(ScalarType::I8, Extension::Unsigned, Purpose::Normal, 0);
const I32: AbiParam = AbiParam::normal(ScalarType::I32);
const I64: AbiParam = AbiParam::normal(ScalarType::I64);

const NONE: &[AbiParam] = &[];
const I32_RESULT: &[AbiParam] = &[I32];
const I64_RESULT: &[AbiParam] = &[I64];
const ONE_I32: &[AbiParam] = &[I32];
const THREE_I64: &[AbiParam] = &[I64, I64, I64];
const FOUR_I64: &[AbiParam] = &[I64, I64, I64, I64];
const EIGHT_I64: &[AbiParam] = &[I64, I64, I64, I64, I64, I64, I64, I64];
const EIGHT_EPIPE_SPAWN: &[AbiParam] =
    &[I32, I32, I64, I32, I64, I32, I32, I32];
const RET: &[AbiParam] = &[I32];
const RET_ADDR: &[AbiParam] = &[I32, I64];
const RET_FD: &[AbiParam] = &[I32, I32];
const RET_FD_BACKLOG: &[AbiParam] = &[I32, I32, I32];
const RET_PATH: &[AbiParam] = &[I32, I32, I64];
const RET_PATH_OPTIONS: &[AbiParam] = &[I32, I32, I64, I32];
const RET_PATH_MODE_RECURSIVE: &[AbiParam] = &[I32, I32, I64, I32, I8_U];
const RET_PIPE_COPY: &[AbiParam] = &[I32, I32, I64, I32, I64, I64];
const RET_PIPE_READ: &[AbiParam] = &[I32, I32, I64, I32, I64, I8_U];
const RET_PIPE_SEQUENTIAL: &[AbiParam] = &[I32, I32, I32, I64, I8_U];
const RET_PIPE_WRITE: &[AbiParam] = &[I32, I32, I32, I64, I64, I8_U];
const RET_SOCKET_READ: &[AbiParam] = &[I32, I32, I32, I64, I8_U];
const RET_SOCKET_WRITE: &[AbiParam] = &[I32, I32, I32, I64, I8_U];
const RET_EPIPE_COMMAND: &[AbiParam] = &[I32, I32, I64];
const RET_RANDOM_FILL: &[AbiParam] = &[I32, I32, I64];
const RET_SLEEP: &[AbiParam] = &[I32, I64, I32];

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
    use crate::compiler_private::{
        AbiExtension as PrivateExtension, AbiPurpose as PrivatePurpose,
        AbiType as PrivateType,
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
    use super::*;

    #[test]
    fn ids_and_names_are_unique_and_bidirectional() {
        for (index, descriptor) in DESCRIPTORS.iter().enumerate() {
            assert_eq!(by_id(descriptor.id as u8), Some(descriptor));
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

        let descriptor = by_id(Id::RuntimeWake as u8).unwrap();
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
            assert!(matches_executable(id as u8, public, I32_RESULT));
            assert!(matches_compiler_private(
                by_id(id as u8).unwrap(),
                private,
                &[private_i32],
            ));
        }
        assert!(!matches_executable(
            Id::SocketBindTcpRaw as u8,
            RET_FD,
            I32_RESULT,
        ));
        assert!(!matches_compiler_private(
            by_id(Id::SocketConnectTcpRaw as u8).unwrap(),
            &[private_i32, private_i32],
            &[private_i32],
        ));
    }

    #[test]
    fn production_wasm_direct_import_inventory_is_exhaustive() {
        let names = [
            "wasm-direct::interface::clock::fill-random-raw",
            "wasm-direct::interface::clock::wall-clock-now-raw",
            "wasm-direct::interface::e-pipe::run-host-raw",
            "wasm-direct::interface::e-pipe::spawn-raw",
            "wasm-direct::interface::filesystem-stream::listdir-raw",
            "wasm-direct::interface::filesystem::fsync",
            "wasm-direct::interface::filesystem::mkdir-raw",
            "wasm-direct::interface::filesystem::open-file-raw",
            "wasm-direct::interface::filesystem::open-file-with-statx-raw",
            "wasm-direct::interface::filesystem::rmdir-raw",
            "wasm-direct::interface::filesystem::statx-raw",
            "wasm-direct::interface::filesystem::unlink-raw",
            "wasm-direct::interface::pipe::close",
            "wasm-direct::interface::pipe::copy-piped",
            "wasm-direct::interface::pipe::get-max-pipe-size",
            "wasm-direct::interface::pipe::get-pipe-size",
            "wasm-direct::interface::pipe::pread-raw",
            "wasm-direct::interface::pipe::pwrite-raw",
            "wasm-direct::interface::pipe::read-raw",
            "wasm-direct::interface::pipe::write-raw",
            "wasm-direct::interface::socket::recv-raw",
            "wasm-direct::interface::socket::send-raw",
            "wasm-direct::interface::socket-stream::accept-multishot-raw",
            "wasm-direct::interface::socket::bind-tcp-raw",
            "wasm-direct::interface::socket::connect-tcp-raw",
            "wasm-direct::interface::socket::listen",
            "wasm-direct::runtime::abort",
            "wasm-direct::runtime::current::id",
            "wasm-direct::runtime::current::wake",
            "wasm-direct::runtime::wake",
        ];

        assert_eq!(names.len(), 30);
        assert!(names.iter().all(|name| compiler_by_name(name).is_some()));
        assert_eq!(
            DESCRIPTORS
                .iter()
                .filter(|descriptor| {
                    descriptor.name().starts_with("wasm-direct::")
                })
                .count(),
            names.len()
        );
    }
}
