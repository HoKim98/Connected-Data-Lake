//! Closed numeric eDMA/ePipe and wasm-direct syscall namespace.

pub use crate::consts::{
    runtime::{
        EPIPE_RUN_HOST_SYMBOL, WORK_ABORT_SYMBOL, WORK_READ_SYMBOL,
        WORK_WAKE_CURRENT_SYMBOL, WORK_WAKE_SYMBOL,
    },
    syscall::DESCRIPTORS,
};
use crate::executable::{AbiParam, Opcode, ScalarType};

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
        // 교시: "wasm-direct-core task spawn + pipe2 로 ... 전용으로 만들어"
        Pipe2Raw = 40,
        SocketRecvRaw = 48,
        SocketSendRaw = 49,
        SocketAcceptMultishotRaw = 50,
        SocketBindTcpRaw = 51,
        SocketConnectTcpRaw = 52,
        SocketListen = 53,
        SocketConnectUnixRaw = 54,
        SocketBindUdpRaw = 55,
        SocketConnectUdpRaw = 56,
        SocketAcceptRaw = 57,
        SocketBindUnixRaw = 58,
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
        EpipeSpawnRaw = 114,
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
/// signature matches. Two widths alone, because the ISA admits two.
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
    /// was in: a tag whose width a consumer read only out of the
    /// *number in its name*. Two of them read it that way.
    /// `polytime_core::consts::guest_layout_field_bytes` matched the two
    /// variants and wrote `size_of::<u32>()` and `size_of::<u64>()`, and the
    /// x86-64 host stub matched them again a few lines from where it called
    /// that very function — so the width of a guest address stood written
    /// down three times, and the guest-work layout block the two sides pass
    /// through the guest's own allocator was free to be written at one of
    /// them and read at another.
    ///
    /// The discriminants spell the same two numbers and stay out of the answer:
    /// reaching one is a cast, and a cast is the reading that goes on
    /// compiling once the variant it names has been renumbered.
    ///
    /// `usize` because every caller of it is placing or striding host memory,
    /// which is what [`crate::executable::AtomicSpelling::bytes`] answers in
    /// too, and it agrees with [`PointerWidth::address`], so the scalar an
    /// address is spelled as and the bytes it takes stay one.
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
/// A slot carrying a guest address states zero scalars. The width of an address
/// is the target's answer rather than the table's, and a table that wrote one
/// anyway would be making a second statement about the same fact: the two
/// disagreed in this table, one call spelling its leading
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
    pub(crate) id: Id,
    pub(crate) name: &'static str,
    pub(crate) params: &'static [Param],
    pub(crate) returns: &'static [Param],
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
    /// are one statement rather than two free to drift apart.
    #[inline]
    pub const fn is_pointer(self, index: usize) -> bool {
        index < self.params.len() && self.params[index].is_address()
    }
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
/// results are its arguments would match a descriptor it leaves unimplemented.
/// The named fields keep each list in its place.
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
/// The check an admission walk runs before it grants a body the syscall's
/// number: the numeric id names the signature and this is what holds a caller
/// to it,
/// so a body that spelled the right id with the wrong arguments stops here,
/// well before the host boundary.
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
/// holds a thirty-two-bit and a sixty-four-bit image to the one signature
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
/// A `const fn` rather than a read through [`by_id`], because whoever emits a
/// host call knows which operation it reaches while it is being written, and
/// the arity is the whole of what the marshalling needs. Answered at compile
/// time it is a fixed-width copy out of the guest's register file; answered at
/// run time it is a search of this table on every call the guest makes.
///
/// An absent arity, where every operation is spelled another way, for the same
/// reason [`by_id`] answers an absent descriptor: an unregistered number names
/// zero signatures, and a zero arity would let it through as an operation that
/// takes zero arguments.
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
/// The numeric [`Id`] is execution authority, the name is audit text, and
/// [`by_id`] is the lookup a decoder uses. This one exists for the frontends,
/// which see a called symbol before anything has assigned it a number.
#[inline]
pub fn compiler_by_name(name: &str) -> Option<&'static Descriptor> {
    DESCRIPTORS
        .iter()
        .find(|descriptor| descriptor.name == name)
}

/// Returns the dedicated instruction one imported runtime builtin selects.
///
/// These builtins carry zero syscall descriptors and leave zero imported
/// records: a frontend selects the typed opcode at the call, so the executable
/// holds the operation and its named registers and zero raw syscall bytes
/// beside it. Every frontend reads this one table, so the five names stand
/// once.
#[inline]
pub fn dedicated_by_name(name: &str) -> Option<Opcode> {
    match name {
        EPIPE_RUN_HOST_SYMBOL => Some(Opcode::EpipeRunHost),
        WORK_ABORT_SYMBOL => Some(Opcode::RuntimeWorkAbort),
        WORK_READ_SYMBOL => Some(Opcode::RuntimeWorkRead),
        WORK_WAKE_CURRENT_SYMBOL => Some(Opcode::RuntimeWorkWakeCurrent),
        WORK_WAKE_SYMBOL => Some(Opcode::RuntimeWorkWake),
        _ => None,
    }
}
