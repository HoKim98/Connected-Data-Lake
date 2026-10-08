//! Closed numeric eDMA/ePipe and wasm-direct syscall namespace.

use crate::{
    consts::{
        EIGHT_I64, FOUR_I64, I32_RESULT, I64_RESULT, RET, RET_ADDR, RET_FD,
        RET_FD_BACKLOG, RET_FD_OPERATION, RET_HANDLE, RET_HANDLE_DEADLINE,
        RET_PATH, RET_PATH_MODE_RECURSIVE, RET_PATH_OPTIONS, RET_PATH_PAIR,
        RET_PIPE_COPY, RET_PIPE_READ, RET_PIPE_READ_SEQUENTIAL,
        RET_PIPE_WRITE, RET_PIPE_WRITE_SEQUENTIAL,
        RET_PROCESS_SPAWN, RET_RANDOM_FILL, RET_SLEEP, RET_SOCKET_READ,
        RET_SOCKET_WRITE, THREE_I64,
    },
    executable::{AbiParam, ScalarType},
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
    /// thirty-two the pipes, forty-eight the sockets, sixty-four the
    /// filesystem, ninety-six the clock, one hundred and twelve the ePipe
    /// host, and one hundred and twenty-eight the host processes. A gap
    /// inside a range is room the range keeps for the operations it will
    /// name.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Id: u8 {
        EdmaRead = 0,
        EdmaWrite = 1,
        EpipeReceive = 2,
        EpipeSend = 3,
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
        SocketConnectUnixRaw = 54,
        SocketBindUdpRaw = 55,
        SocketConnectUdpRaw = 56,
        FilesystemOpenFileRaw = 64,
        FilesystemOpenFileWithStatxRaw = 65,
        FilesystemStatxRaw = 66,
        FilesystemMkdirRaw = 67,
        FilesystemUnlinkRaw = 68,
        FilesystemFsync = 69,
        FilesystemRmdirRaw = 70,
        FilesystemFlock = 71,
        FilesystemReadLinkRaw = 72,
        FilesystemRenameRaw = 73,
        FilesystemStreamListdirRaw = 80,
        TimeSleepRaw = 98,
        ClockWallClockNowRaw = 96,
        ClockFillRandomRaw = 97,
        EpipeHostSubmit = 113,
        ProcessSpawnRaw = 128,
        ProcessStatus = 129,
        ProcessWait = 130,
        ProcessTerminate = 131,
        ProcessRelease = 132,
    }
    from_byte(u8), "Decodes a registered numeric syscall ID.",
    to_byte() -> u8, "Encodes this identity back to its registered ID."
}

/// The pointer width a PolyASM image's target fixes.
///
/// A guest address occupies exactly one scalar and which one is the target's
/// answer, so this is what a caller hands the table when it asks whether a
/// signature matches. Two widths and no other, because the ISA admits two.
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    ::num_enum::IntoPrimitive,
    ::num_enum::TryFromPrimitive,
)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "clap", derive(::clap::ValueEnum))]
#[repr(u8)]
pub enum PointerWidth {
    /// Thirty-two-bit addresses, as `polyasm32-unknown-unknown` compiles them
    /// and as the 32-bit port of a `polyasm-unknown-unknown` image carries
    /// them.
    #[cfg_attr(feature = "clap", value(name = "32"))]
    Bits32 = 32,
    /// Sixty-four-bit addresses, as `polyasm64-unknown-unknown` compiles them
    /// and as the 64-bit port of a `polyasm-unknown-unknown` image carries
    /// them.
    #[cfg_attr(feature = "clap", value(name = "64"))]
    Bits64 = 64,
}

impl PointerWidth {
    /// Returns the ABI parameter one guest address occupies at this width.
    #[inline]
    pub const fn address(self) -> AbiParam {
        match self {
            Self::Bits32 => AbiParam::normal(ScalarType::I32),
            Self::Bits64 => AbiParam::normal(ScalarType::I64),
        }
    }

    /// Returns how many bytes one guest address occupies at this width.
    ///
    /// The absence this closes is the one [`crate::executable::ScalarType`]
    /// was in: a tag whose width a consumer could read only out of the
    /// *number in its name*. Two of them read it that way.
    /// `polytime_core::consts::guest_layout_field_bytes` matched the two
    /// variants and wrote `size_of::<u32>()` and `size_of::<u64>()`, and the
    /// x86-64 host stub matched them again a few lines from where it called
    /// that very function — so the width of a guest address stood written
    /// down three times, and the guest-work layout block the two sides pass
    /// through the guest's own allocator could be written at one of them and
    /// read at another.
    ///
    /// The discriminants spell the same two numbers and are not what answers:
    /// reaching one is a cast, and a cast is the reading that goes on
    /// compiling once the variant it names has been renumbered.
    ///
    /// `usize` because every caller of it is placing or striding host memory,
    /// which is what [`crate::executable::AtomicSpelling::bytes`] answers in
    /// too. It is held against [`PointerWidth::address`] in this module's own
    /// tests, so the scalar an address is spelled as and the bytes it takes
    /// cannot come apart.
    #[inline]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Bits32 => ::core::mem::size_of::<u32>(),
            Self::Bits64 => ::core::mem::size_of::<u64>(),
        }
    }
}

/// One argument or result slot of a registered syscall.
///
/// A slot carrying a guest address states no scalar. The width of an address
/// is the target's answer and never the table's, and a table that wrote one
/// anyway would be making a second statement about the same fact: the two
/// could disagree, and in this table they did, one call spelling its leading
/// out-pointer thirty-two bits wide while its neighbours spelled the same slot
/// as a full word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Param {
    /// A guest address, whose scalar [`PointerWidth::address`] answers.
    Address,
    /// A value of the same width on every target.
    Scalar(AbiParam),
}

impl Param {
    /// Returns the ABI parameter this slot takes at one pointer width.
    #[inline]
    pub const fn at(self, width: PointerWidth) -> AbiParam {
        match self {
            Self::Address => width.address(),
            Self::Scalar(param) => param,
        }
    }

    /// Returns whether this slot carries a guest address.
    #[inline]
    pub const fn is_address(self) -> bool {
        matches!(self, Self::Address)
    }
}

/// Canonical audit name and typed signature for one numeric syscall.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    id: Id,
    name: &'static str,
    params: &'static [Param],
    returns: &'static [Param],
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

    /// Returns the canonical PolyASM argument slots.
    #[inline]
    pub const fn params(self) -> &'static [Param] {
        self.params
    }

    /// Returns the canonical PolyASM result slots.
    #[inline]
    pub const fn returns(self) -> &'static [Param] {
        self.returns
    }

    /// Returns whether one argument slot carries a guest address.
    ///
    /// Read off the slot itself, so this and the signature the table publishes
    /// are one statement rather than two that can drift apart.
    #[inline]
    pub const fn is_pointer(self, index: usize) -> bool {
        index < self.params.len() && self.params[index].is_address()
    }
}

macro_rules! descriptors {
    ($($id:ident, $name:literal, $params:ident, $returns:ident;)+) => {
        /// Complete closed syscall table in numeric-ID order.
        pub const DESCRIPTORS: &[Descriptor] = &[
            $(Descriptor {
                id: Id::$id,
                name: $name,
                params: $params,
                returns: $returns,
            },)+
        ];
    };
}

descriptors! {
    EdmaRead, "polyasm::edma::read", FOUR_I64, I64_RESULT;
    EdmaWrite, "polyasm::edma::write", FOUR_I64, I64_RESULT;
    EpipeReceive, "polyasm::epipe::receive", THREE_I64, I64_RESULT;
    EpipeSend, "polyasm::epipe::send", THREE_I64, I64_RESULT;
    PipePreadRaw, "wasm-direct::interface::pipe::pread-raw", RET_PIPE_READ, I32_RESULT;
    PipePwriteRaw, "wasm-direct::interface::pipe::pwrite-raw", RET_PIPE_WRITE, I32_RESULT;
    PipeCopyPiped, "wasm-direct::interface::pipe::copy-piped", RET_PIPE_COPY, I32_RESULT;
    PipeClose, "wasm-direct::interface::pipe::close", RET_FD, I32_RESULT;
    PipeGetMaxPipeSize, "wasm-direct::interface::pipe::get-max-pipe-size", RET, I32_RESULT;
    PipeGetPipeSize, "wasm-direct::interface::pipe::get-pipe-size", RET_FD, I32_RESULT;
    PipeReadRaw, "wasm-direct::interface::pipe::read-raw", RET_PIPE_READ_SEQUENTIAL, I32_RESULT;
    PipeWriteRaw, "wasm-direct::interface::pipe::write-raw", RET_PIPE_WRITE_SEQUENTIAL, I32_RESULT;
    SocketRecvRaw, "wasm-direct::interface::socket::recv-raw", RET_SOCKET_READ, I32_RESULT;
    SocketSendRaw, "wasm-direct::interface::socket::send-raw", RET_SOCKET_WRITE, I32_RESULT;
    SocketAcceptMultishotRaw, "wasm-direct::interface::socket-stream::accept-multishot-raw", RET_FD, I32_RESULT;
    SocketBindTcpRaw, "wasm-direct::interface::socket::bind-tcp-raw", RET_ADDR, I32_RESULT;
    SocketConnectTcpRaw, "wasm-direct::interface::socket::connect-tcp-raw", RET_ADDR, I32_RESULT;
    SocketListen, "wasm-direct::interface::socket::listen", RET_FD_BACKLOG, I32_RESULT;
    SocketConnectUnixRaw, "wasm-direct::interface::socket::connect-unix-raw", RET_PATH, I32_RESULT;
    SocketBindUdpRaw, "wasm-direct::interface::socket::bind-udp-raw", RET_ADDR, I32_RESULT;
    SocketConnectUdpRaw, "wasm-direct::interface::socket::connect-udp-raw", RET_ADDR, I32_RESULT;
    FilesystemOpenFileRaw, "wasm-direct::interface::filesystem::open-file-raw", RET_PATH_OPTIONS, I32_RESULT;
    FilesystemOpenFileWithStatxRaw, "wasm-direct::interface::filesystem::open-file-with-statx-raw", RET_PATH_OPTIONS, I32_RESULT;
    FilesystemStatxRaw, "wasm-direct::interface::filesystem::statx-raw", RET_PATH, I32_RESULT;
    FilesystemMkdirRaw, "wasm-direct::interface::filesystem::mkdir-raw", RET_PATH_MODE_RECURSIVE, I32_RESULT;
    FilesystemUnlinkRaw, "wasm-direct::interface::filesystem::unlink-raw", RET_PATH, I32_RESULT;
    FilesystemFsync, "wasm-direct::interface::filesystem::fsync", RET_FD, I32_RESULT;
    FilesystemRmdirRaw, "wasm-direct::interface::filesystem::rmdir-raw", RET_PATH, I32_RESULT;
    FilesystemFlock, "wasm-direct::interface::filesystem::flock", RET_FD_OPERATION, I32_RESULT;
    FilesystemReadLinkRaw, "wasm-direct::interface::filesystem::read-link-raw", RET_PATH_PAIR, I32_RESULT;
    FilesystemRenameRaw, "wasm-direct::interface::filesystem::rename-raw", RET_PATH_PAIR, I32_RESULT;
    FilesystemStreamListdirRaw, "wasm-direct::interface::filesystem-stream::listdir-raw", RET_PATH, I32_RESULT;
    ClockWallClockNowRaw, "wasm-direct::interface::clock::wall-clock-now-raw", RET, I32_RESULT;
    TimeSleepRaw, "wasm-direct::interface::time::sleep-raw", RET_SLEEP, I32_RESULT;
    ClockFillRandomRaw, "wasm-direct::interface::clock::fill-random-raw", RET_RANDOM_FILL, I32_RESULT;
    EpipeHostSubmit, "epipe_host::submit", EIGHT_I64, I64_RESULT;
    ProcessSpawnRaw, "wasm-direct::interface::process::spawn-raw", RET_PROCESS_SPAWN, I32_RESULT;
    ProcessStatus, "wasm-direct::interface::process::status", RET_HANDLE, I32_RESULT;
    ProcessWait, "wasm-direct::interface::process::wait", RET_HANDLE_DEADLINE, I32_RESULT;
    ProcessTerminate, "wasm-direct::interface::process::terminate", RET_HANDLE, I32_RESULT;
    ProcessRelease, "wasm-direct::interface::process::release", RET_HANDLE, I32_RESULT;
}

/// Returns a descriptor by execution-authoritative numeric ID.
#[inline]
pub fn by_id(id: u8) -> Option<&'static Descriptor> {
    let id = Id::from_byte(id)?;
    DESCRIPTORS.iter().find(|descriptor| descriptor.id == id)
}

/// One executable signature held up against the syscall the table declares.
///
/// [`Offered::params`] and [`Offered::returns`] are both `&[AbiParam]` and
/// were adjacent parameters, which accepts them in each other's places in
/// silence: a body whose arguments are the syscall's results and whose
/// results are its arguments would match a descriptor it does not implement,
/// and the refusal this check exists to make would never happen.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Offered<'a> {
    /// The execution-authoritative numeric ID the body claims.
    pub id: u8,

    /// The arguments the body takes.
    pub params: &'a [AbiParam],

    /// The results the body answers.
    pub returns: &'a [AbiParam],

    /// The pointer width the image is read at.
    pub width: PointerWidth,
}

/// Answers whether one call's signature is exactly the one the table declares.
///
/// The check a verifier runs before it grants a body the syscall's number:
/// the numeric id names the contract and this is what holds a caller to it,
/// so a body that spelled the right id with the wrong arguments is refused
/// here, well before the host boundary.
pub fn matches_executable(offered: Offered<'_>) -> bool {
    let Some(descriptor) = by_id(offered.id) else {
        return false;
    };
    slots_match(descriptor.params(), offered.params, offered.width)
        && slots_match(descriptor.returns(), offered.returns, offered.width)
}

/// Answers whether one emitted list fills the slots the table declares.
///
/// An address slot admits exactly the scalar `width` names, so the same table
/// holds a thirty-two-bit and a sixty-four-bit image to the one contract
/// where a second table would restate it for the other width.
fn slots_match(
    slots: &[Param],
    actual: &[AbiParam],
    width: PointerWidth,
) -> bool {
    slots.len() == actual.len()
        && slots
            .iter()
            .zip(actual)
            .all(|(slot, param)| slot.at(width) == *param)
}

/// Answers how many arguments the operation one numeric ID names takes.
///
/// A `const fn` and not a read through [`by_id`], because whoever emits a host
/// call knows which operation it reaches while it is being written, and the
/// arity is the whole of what the marshalling needs. Answered at compile time
/// it is a fixed-width copy out of the guest's register file; answered at run
/// time it is a search of this table on every call the guest makes.
///
/// Nothing, where no operation is spelled that way, for the same reason
/// [`by_id`] answers nothing: an unregistered number names no contract, and a
/// zero arity would let it through as an operation that takes no arguments.
pub const fn arity(id: u8) -> Option<usize> {
    let mut index = 0;
    while index < DESCRIPTORS.len() {
        let descriptor = DESCRIPTORS[index];
        if descriptor.id.to_byte() == id {
            return Some(descriptor.params.len());
        }
        index += 1;
    }
    None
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

    /// The width really is carried by a serialiser under the gate.
    ///
    /// A `cfg_attr` naming a feature nothing spells compiles and derives
    /// nothing, and a build with the gate on would then look exactly like a
    /// build with it off. The bound is what tells the two apart: this asks
    /// the compiler for the two impls by name, so a gate spelled wrong stops
    /// the build here instead of leaving `polytime-core` back on its adapter.
    #[cfg(feature = "serde")]
    #[test]
    fn a_pointer_width_is_carried_by_a_serialiser() {
        fn carried<T>()
        where
            T: ::serde::Serialize + ::serde::de::DeserializeOwned,
        {
        }

        carried::<PointerWidth>();
    }

    /// A pointer width states its bytes and its scalar as one fact.
    ///
    /// [`PointerWidth::bytes`] is a table of its own and this is what holds
    /// it to [`PointerWidth::address`]: the bytes a width takes are the bytes
    /// the scalar it spells an address as takes, so a width that answered the
    /// two apart would hand the guest-work layout block a stride one side
    /// writes and the other does not read.
    #[test]
    fn every_pointer_width_states_the_bytes_its_scalar_takes() {
        for width in [PointerWidth::Bits32, PointerWidth::Bits64] {
            assert_eq!(
                Some(width.bytes()),
                usize::try_from(crate::answer::scalar_bytes(
                    width.address().ty
                ))
                .ok(),
                "{width:?} states two widths and not one"
            );
        }
    }

    #[test]
    fn unknown_ids_and_names_fail_closed() {
        assert_eq!(by_id(255), None);
        assert_eq!(compiler_by_name("unknown"), None);
    }

    /// Operations with dedicated opcodes cannot be selected through a raw
    /// syscall byte.
    ///
    /// These were once entries in this table and therefore operands of
    /// `CallIndirectHost`. Keeping either their number or their compiler name
    /// here would retain a second, untyped spelling of the dedicated row.
    #[test]
    fn dedicated_operations_are_not_raw_syscalls() {
        for id in [16, 17, 18, 19, 112, 114] {
            assert_eq!(
                by_id(id),
                None,
                "dedicated operation {id} is a syscall"
            );
            assert_eq!(
                arity(id),
                None,
                "dedicated operation {id} has an arity"
            );
        }

        for name in [
            "wasm-direct::runtime::abort",
            "wasm-direct::runtime::wake",
            "wasm-direct::runtime::current::wake",
            "wasm-direct::runtime::current::id",
            "wasm-direct::interface::e-pipe::run-host-raw",
            "wasm-direct::interface::e-pipe::spawn-raw",
        ] {
            assert_eq!(
                compiler_by_name(name),
                None,
                "dedicated operation {name} is a compiler syscall"
            );
        }
    }

    /// The compile-time arity answers exactly what the descriptor declares.
    ///
    /// Two readings of one fact, so the one a host call is emitted against is
    /// held to the one a verifier checks a body's signature against.
    #[test]
    fn the_constant_arity_is_the_declared_arity() {
        for descriptor in DESCRIPTORS {
            assert_eq!(
                arity(descriptor.id.to_byte()),
                Some(descriptor.params().len()),
                "{} is emitted against an arity the table does not declare",
                descriptor.name(),
            );
        }
        assert_eq!(arity(255), None);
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
            "{dropped:?} is in the inventory and missing from the table"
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
