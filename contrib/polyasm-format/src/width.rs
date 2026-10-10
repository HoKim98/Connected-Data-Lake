//! At what width one scalar integer row reads its operands.
//!
//! PolyASM carries every integer operation twice. `Xadd32` reads the low word
//! of each operand, adds them there so a carry out of bit thirty-one is lost,
//! and fills the register with zeros above the sum. `Xadd64` is the whole
//! register. They are two instructions instead of one instruction at two
//! sizes, and the spelling of the name is what separates them.
//!
//! **The width is the opcode's**, the way the address width in
//! [`crate::access`] is: the container leaves every program free to mix both
//! widths, and the emitting machine's register file leaves the meaning of the
//! arithmetic to the program.
//!
//! # Beside the registry
//!
//! Every machine needs the answer and reads it here: the eBPF lowering as
//! `ALU32` against `ALU64`, the interpreter as `wide(low(a) op low(b))`
//! against the plain operation, and the Verilog design as the width of each
//! arithmetic line. A machine that reaches for it gets the registry's answer
//! or an absent answer.
//!
//! # What answers
//!
//! A row answers when it reads integer operands at a stated width. The
//! thirty-two-bit and sixty-four-bit arithmetic rows stay paired. `Bswap16`
//! reads exactly sixteen bits and reverses their two bytes. It writes that
//! value with zeroes in bits sixteen through sixty-three.
//!
//! `Xadd32UoverflowTrap` and `Xadd64UoverflowTrap` answer too: [`crate::fault`]
//! declares that they stop on a carry out of the top bit, and **which bit that
//! is, is this call's answer**.
//!
//! The fifty-two `BrIfX*` spellings answer, twenty-six low and twenty-six
//! whole, because each of them reads two integer operands and compares them
//! at a width its name states. [`condition`] answers for `BrIf`, `BrIfNot` and
//! the four selects.
//!
//! # Two answers that follow from the width
//!
//! A shift count past the width and a divisor of zero are both questions the
//! width settles. [`Width::shift_count`] and [`Width::divisor`] are those two
//! answers. They are calls, so a machine reads the meaning itself and holds
//! zero numbers of its own to combine.
//!
//! A row answers `None` where the question stays open, and there are three
//! kinds. A conversion states its width in its *result*, so `Zext32` and
//! `Sext16` name zero operand widths here. A move, a constant, a transfer and a
//! memory access read zero arithmetic operands. A float or vector row
//! reads another bank, and the lane geometry those carry is
//! [`crate::packed`]'s to answer.
//!
//! # What a row writes, beside what it reads
//!
//! [`width`], [`condition`] and everything derived from them are about
//! operands. Two answers here are about the register a row *writes*, and they
//! are here because the width is the same notion in both directions.
//!
//! [`Width::answered`] says what a narrow answer leaves in the rest of the
//! register it writes, for every bank at once, and [`precision`] says how
//! wide a floating row's answer is, which is the width that call is asked at.
//!
//! # The floating file, read as well as written
//!
//! [`operand_precision`] stands to the floating file as [`width`] stands to
//! the integer one: what a row *reads*, opposite what [`precision`] says a
//! row writes.
//!
//! # The six extension rows
//!
//! `Zext8`, `Zext16`, `Zext32`, `Sext8`, `Sext16` and `Sext32` state their
//! width in what they *write*, so [`width`] answers absent for them. How many
//! low bits each one *reads* is [`extension`]'s answer.
//!
//! [`Extension`] is that answer, and it stands apart from [`Width`]: an
//! extension reads eight bits or sixteen as readily as thirty-two, and it
//! carries whether the highest bit it read fills the register above itself.
//! [`Extension::extended`] is [`Width::answered`] for the one family whose
//! fill is a sign at times.
//!
//! # The four fills
//!
//! The format states a fill for four families: [`extension`] for the six
//! extension rows, a narrow load through [`crate::access::Value::Integer`],
//! the low half of the scalar table through [`Width`], and a constant through
//! [`crate::immediate::Immediate`]. [`seated`] answers all four in one type,
//! so the two sides of a narrow comparison are compared with `==` and every
//! caller writes zero rules. [`zero_filled`] is derived from it. A hundred and
//! forty-four rows seat, thirty-two with a sign and a hundred and twelve with
//! zeroes.

use crate::consts::width::EXTENSION_ROWS;
use crate::executable::Opcode;

/// The width one scalar integer row reads its operands at.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Width {
    /// The low sixteen bits, with every result bit above bit fifteen zero.
    Sixteen,

    /// The low thirty-two bits of each operand, with the result filled from a
    /// zero above bit thirty-one.
    Low,

    /// Every bit of each operand.
    Whole,
}

impl Width {
    /// Answers how many bits this width names.
    ///
    /// A machine that spells a mask or a slice writes this, and a number of
    /// its own is the thing asking here removes.
    #[inline]
    pub const fn bits(self) -> u32 {
        match self {
            Self::Sixteen => 16,
            Self::Low => 32,
            Self::Whole => 64,
        }
    }

    /// Answers whether this width is narrower than the register holding it.
    ///
    /// The question a lowering actually asks: a row at the file's width is
    /// written plainly and a row below it has to be cut and filled. Reading
    /// it as a question keeps a machine from comparing [`Width::bits`]
    /// against a register size it would have to know.
    #[inline]
    pub const fn is_narrowed(self) -> bool {
        matches!(self, Self::Sixteen | Self::Low)
    }

    /// Answers the bits of one value a row of this width reads.
    ///
    /// A whole row reads the register and a low row reads its low word, and
    /// the cut is derived from [`Width::bits`] rather than from a mask
    /// written here, so a width added later cuts by the same sentence.
    #[inline]
    pub const fn narrowed(self, value: u64) -> u64 {
        value & (u64::MAX >> (u64::BITS - self.bits()))
    }

    /// Answers the whole register one answer of this width leaves behind.
    ///
    /// **A row defines every bit of the register it writes.** An answer
    /// narrower than the register is filled with zeroes above itself, and the
    /// bits above it are the row's answer just as much as the bits inside it
    /// are. A write to the register replaces every bit it held before,
    /// in any bank, at any precision.
    ///
    /// # Why this is a sentence about the whole register file
    ///
    /// The format states the sign of a narrow answer in three places and the
    /// fill in zero of them.
    /// [`crate::access::Value::Integer::signed`] says whether a narrow load
    /// extends the sign it read; [`crate::packed::Lane::signed`] says the
    /// same of a lane crossing into a wider register, and answers `None` for
    /// a lane that keeps its width; [`crate::access::Value::Float`] carries
    /// zero sign, on the ground that "a float keeps its own width". Every
    /// one of those says what happens when a sign *is* named and leaves the
    /// case with zero sign to whoever reads it. **Absence of a sign still
    /// has an answer**, and this is the answer: zeroes.
    ///
    /// So a `FSelect32` leaves zeroes above the arm it took on every machine.
    ///
    /// The integer bank is the same sentence:
    /// [`Width::Low`] already says a low row's result is "filled from a zero
    /// above bit thirty-one", which is this call at that width. Stating it
    /// once here is what keeps `XSelect32` and `FSelect32` answering by one
    /// rule instead of two.
    ///
    /// # Why it stands apart from [`Width::narrowed`]
    ///
    /// They agree on every value and they are two statements.
    /// [`Width::narrowed`] says which bits of an *operand* a row reads;
    /// this says which bits of the *register it writes* the row defines.
    /// A format that left the half above a narrow answer alone, or carried
    /// what the source held there, would change this one and leave that one.
    /// The body is derived from [`Width::narrowed`] so each mask is written
    /// once, exactly the way [`Width::signed`] derives from it.
    #[inline]
    pub const fn answered(self, computed: u64) -> u64 {
        self.narrowed(computed)
    }

    /// Answers how far a shift of this width moves, for the count named.
    ///
    /// **A shift count is read modulo the width**, so a row told to move its
    /// operand by thirty-two moves a low row by zero places and a whole row by
    /// thirty-two, the way Rust's `wrapping_shl` and `wrapping_shr` mask. A
    /// machine lowering to a target that shifts a value to zero at a count
    /// past its width reads this and masks.
    /// The count is taken from the whole register the operand names, because
    /// the mask leaves at most six bits and every bit above them is dropped
    /// whichever half of the register it sat in. Those six live in the lowest
    /// byte, which is why the answer is read out of that byte and every
    /// conversion on the way is total.
    #[inline]
    pub const fn shift_count(self, count: u64) -> u32 {
        let [taken, ..] = (count & (u64::from(self.bits()) - 1)).to_le_bytes();
        u32::from(taken)
    }

    /// Answers one value read as a signed number of this width.
    ///
    /// The sibling of [`Width::narrowed`]: that one says which bits a row
    /// reads and this one says what those bits are worth where the row reads
    /// them as signed. A low row's top bit is bit thirty-one rather than bit
    /// sixty-three, and a machine that reached for the register's own sign
    /// answered a positive number for every negative thirty-two-bit operand.
    #[inline]
    pub const fn signed(self, value: u64) -> i64 {
        let slack = u64::BITS - self.bits();
        (self.narrowed(value) << slack).cast_signed() >> slack
    }

    /// Answers the divisor one division of this width names, absent at zero.
    ///
    /// **A division by zero has an absent value**: the answer is absent, and a
    /// machine that reads absence here stops on the step instead of choosing
    /// a number. eBPF's own answer (zero from a divide, the dividend from a
    /// remainder) is eBPF's and belongs to the machine that emulates eBPF.
    ///
    /// The divisor is [`Width::narrowed`] first, because zero at one width
    /// differs from zero at the other: a divisor of `0x1_0000_0000` divides a
    /// whole row and is zero to a low one.
    #[inline]
    pub const fn divisor(self, named: u64) -> Option<u64> {
        match self.narrowed(named) {
            0 => None,
            taken => Some(taken),
        }
    }

    /// Answers whether a condition of this width holds.
    ///
    /// **A condition is an operand, so a row reads it at the width the row
    /// carries**, exactly the way it reads the count of a shift and the
    /// divisor of a division. `XSelect32` is a thirty-two-bit row and asks
    /// its low word; `XSelect64` is a whole one and asks the whole register.
    ///
    /// eBPF reads a thirty-two-bit condition with `JMP32` and a whole one
    /// with `JMP`, which is this sentence, and every machine reads it from
    /// here, so a condition empty in its low word and set above it takes one
    /// arm everywhere.
    #[inline]
    pub const fn truth(self, condition: u64) -> bool {
        self.narrowed(condition) != 0
    }
}

/// How many low bits one extension reads, and whether it reads them signed.
///
/// An extension additionally carries whether the source sign fills the
/// result. Its source is eight bits at times, which every arithmetic row leaves
/// unread, so an extension carries a bit count of its own,
/// and the sign beside it, because the two together are one sentence — the
/// same operand read as a signed number or an unsigned one is two different
/// registers afterwards, and each number means something only beside the other.
///
/// # Why the answer is what a row *reads*
///
/// [`width`] answers absent for these six rows because the number in their
/// name is the width of what they *write* — a `Zext32` writes a whole
/// register whose top half is zero, and its operand is a whole register too.
/// This says the other half: how much of the operand survives, which is the
/// number every machine needs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    /// How many low bits of the operand are read.
    bits: u32,

    /// Whether the highest of those bits fills the register above them.
    signed: bool,
}

impl Extension {
    /// Answers the extension one width and sign name, where the pair names
    /// one.
    ///
    /// **The constructor this type lacked.** Every [`Extension`] in
    /// this crate came out of the registry — [`extension`] reads one off an
    /// opcode — so a consumer holding a width from anywhere else had zero ways
    /// to ask for the matching cut. That is the root of the fault
    /// [`crate::executable::ScalarType::bits`] documents: the only place a
    /// consumer had to derive a narrow ABI argument's mask from was
    /// unreachable, so `polytime-core` wrote `0xff`, `0xffff` and
    /// `0xffff_ffff` beside its own copy of the match instead. Four machines
    /// had already done the same, which [`Extension::mask`] records.
    ///
    /// Absent at the register's own width and beyond. An extension is what a
    /// row leaves *above* the bits it read, and a value filling the register
    /// leaves zero bits above itself; a caller holding a whole-width value asks
    /// a question whose answer is absent, rather than one with a wrong answer.
    /// Derived from [`Width::Whole`], because how wide a whole
    /// register is has one statement in this format.
    #[inline]
    #[must_use]
    pub const fn narrower(bits: u32, signed: bool) -> Option<Self> {
        match bits < Width::Whole.bits() {
            true => Some(Self { bits, signed }),
            false => None,
        }
    }

    /// Answers how many low bits of its operand this extension reads.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.bits
    }

    /// Answers those same bits as a count of whole bytes.
    ///
    /// Every extension this format carries reads a whole number of bytes, and
    /// three machines ask the question that way: an assembler names `sxtb`
    /// against `sxth` by the byte and a host encoder takes a byte count
    /// directly. The division is performed here so that every machine reads
    /// the bits-to-bytes conversion from this one place.
    #[inline]
    pub const fn bytes(self) -> u32 {
        self.bits / u8::BITS
    }

    /// Answers whether the top bit read fills the register above itself.
    ///
    /// Read as a question rather than as a sign so a machine picks between
    /// two spellings while holding zero names, the way [`Width::is_narrowed`]
    /// is asked.
    #[inline]
    pub const fn is_signed(self) -> bool {
        self.signed
    }

    /// Answers the mask of the bits this extension reads.
    ///
    /// Four machines wrote this constant out — `0xff`, `0xffff`,
    /// `0xffff_ffff`, and twice as `u8::MAX` widened — each read off the
    /// opcode's spelling. It is derived from [`Extension::bits`] here so the
    /// mask and the bit count always say the same thing.
    #[inline]
    pub const fn mask(self) -> u64 {
        u64::MAX >> (u64::BITS - self.bits)
    }

    /// Answers the bits of one operand this extension reads.
    ///
    /// The sibling of [`Width::narrowed`], including eight-bit extensions.
    #[inline]
    pub const fn narrowed(self, value: u64) -> u64 {
        value & self.mask()
    }

    /// Answers the whole register this extension leaves behind.
    ///
    /// **A row defines every bit of the register it writes**, which is
    /// [`Width::answered`]'s sentence, and this is that sentence for the one
    /// family whose fill is a sign at times: an unsigned extension leaves
    /// zeroes above the bits it read and a signed one leaves copies of the
    /// highest bit it read. Both halves are derived from
    /// [`Extension::narrowed`] and [`Extension::bits`], so each mask and each
    /// shift distance is written once.
    #[inline]
    pub const fn extended(self, value: u64) -> u64 {
        let slack = u64::BITS - self.bits;
        if self.signed {
            ((value << slack).cast_signed() >> slack).cast_unsigned()
        } else {
            self.narrowed(value)
        }
    }
}

/// Answers at what width one scalar integer row reads its operands.
///
/// `None` where the row states zero such widths, which is every conversion,
/// every move, every constant, every transfer, every access and every row of
/// the float and vector banks. See this module's own documentation for why
/// each of those stays silent here rather than saying sixty-four.
#[inline]
pub const fn width(opcode: Opcode) -> Option<Width> {
    Some(match opcode {
        Opcode::Bswap16 => Width::Sixteen,
        Opcode::Xadd32
        | Opcode::Xadd32UoverflowTrap
        | Opcode::Xadd32U8
        | Opcode::Xadd32U32
        | Opcode::Xacc32U32
        | Opcode::Xand32U32
        | Opcode::Xmadd32
        | Opcode::Xsub32
        | Opcode::Xsub32U8
        | Opcode::Xsub32U32
        | Opcode::XMul32
        | Opcode::Xmul32S8
        | Opcode::Xmul32S32
        | Opcode::XDiv32S
        | Opcode::XDiv32U
        | Opcode::XRem32S
        | Opcode::XRem32U
        | Opcode::XBand32
        | Opcode::Xband32S8
        | Opcode::Xband32S32
        | Opcode::XBor32
        | Opcode::Xbor32S8
        | Opcode::Xbor32S32
        | Opcode::XBxor32
        | Opcode::Xbxor32S8
        | Opcode::Xbxor32S32
        | Opcode::XBnot32
        | Opcode::Xneg32
        | Opcode::XAbs32
        | Opcode::Xctz32
        | Opcode::Xclz32
        | Opcode::Xpopcnt32
        | Opcode::Xlowbits32U6
        | Opcode::Xrotl32
        | Opcode::Xrotr32
        | Opcode::Xshl32
        | Opcode::Xshl32U6
        | Opcode::Xshr32S
        | Opcode::Xshr32SU6
        | Opcode::Xshr32U
        | Opcode::Xshr32UU6
        | Opcode::Xmin32U
        | Opcode::Xmin32S
        | Opcode::Xmax32U
        | Opcode::Xmax32S
        | Opcode::XSelect32
        | Opcode::Xeq32
        | Opcode::Xneq32
        | Opcode::Xslt32
        | Opcode::Xslteq32
        | Opcode::Xult32
        | Opcode::Xulteq32
        | Opcode::Xsgt32
        | Opcode::Xsgteq32
        | Opcode::Xugt32
        | Opcode::Xugteq32
        | Opcode::Bswap32
        | Opcode::BrIfXeq32
        | Opcode::BrIfXneq32
        | Opcode::BrIfXslt32
        | Opcode::BrIfXslteq32
        | Opcode::BrIfXult32
        | Opcode::BrIfXulteq32
        | Opcode::BrIfXsgt32
        | Opcode::BrIfXsgteq32
        | Opcode::BrIfXugt32
        | Opcode::BrIfXugteq32
        | Opcode::BrIfXeq32I8
        | Opcode::BrIfXeq32I32
        | Opcode::BrIfXneq32I8
        | Opcode::BrIfXneq32I32
        | Opcode::BrIfXslt32I8
        | Opcode::BrIfXslt32I32
        | Opcode::BrIfXsgt32I8
        | Opcode::BrIfXsgt32I32
        | Opcode::BrIfXslteq32I8
        | Opcode::BrIfXslteq32I32
        | Opcode::BrIfXsgteq32I8
        | Opcode::BrIfXsgteq32I32
        | Opcode::BrIfXult32U8
        | Opcode::BrIfXult32U32
        | Opcode::BrIfXulteq32U8
        | Opcode::BrIfXulteq32U32
        | Opcode::BrIfXugt32U8
        | Opcode::BrIfXugt32U32
        | Opcode::BrIfXugteq32U8
        | Opcode::BrIfXugteq32U32
        | Opcode::XaddBrIfXneq32I32 => Width::Low,

        Opcode::Xadd64
        | Opcode::Xadd64UoverflowTrap
        | Opcode::Xadd64U8
        | Opcode::Xadd64U32
        | Opcode::Xacc64U32
        | Opcode::Xand64U32
        | Opcode::Xmadd64
        | Opcode::Xsub64
        | Opcode::Xsub64U8
        | Opcode::Xsub64U32
        | Opcode::XMul64
        | Opcode::Xmul64S8
        | Opcode::Xmul64S32
        | Opcode::XDiv64S
        | Opcode::XDiv64U
        | Opcode::XRem64S
        | Opcode::XRem64U
        | Opcode::XBand64
        | Opcode::Xband64S8
        | Opcode::Xband64S32
        | Opcode::XBor64
        | Opcode::Xbor64S8
        | Opcode::Xbor64S32
        | Opcode::XBxor64
        | Opcode::Xbxor64S8
        | Opcode::Xbxor64S32
        | Opcode::XBnot64
        | Opcode::Xneg64
        | Opcode::XAbs64
        | Opcode::Xctz64
        | Opcode::Xclz64
        | Opcode::Xpopcnt64
        | Opcode::Xlowbits64U6
        | Opcode::Xrotl64
        | Opcode::Xrotr64
        | Opcode::Xshl64
        | Opcode::Xshl64U6
        | Opcode::Xshr64S
        | Opcode::Xshr64SU6
        | Opcode::Xshr64U
        | Opcode::Xshr64UU6
        | Opcode::Xmin64U
        | Opcode::Xmin64S
        | Opcode::Xmax64U
        | Opcode::Xmax64S
        | Opcode::XSelect64
        | Opcode::Xeq64
        | Opcode::Xneq64
        | Opcode::Xslt64
        | Opcode::Xslteq64
        | Opcode::Xult64
        | Opcode::Xulteq64
        | Opcode::Xsgt64
        | Opcode::Xsgteq64
        | Opcode::Xugt64
        | Opcode::Xugteq64
        | Opcode::Bswap64
        | Opcode::BrIfXeq64
        | Opcode::BrIfXneq64
        | Opcode::BrIfXslt64
        | Opcode::BrIfXslteq64
        | Opcode::BrIfXult64
        | Opcode::BrIfXulteq64
        | Opcode::BrIfXsgt64
        | Opcode::BrIfXsgteq64
        | Opcode::BrIfXugt64
        | Opcode::BrIfXugteq64
        | Opcode::BrIfXeq64I8
        | Opcode::BrIfXeq64I32
        | Opcode::BrIfXneq64I8
        | Opcode::BrIfXneq64I32
        | Opcode::BrIfXslt64I8
        | Opcode::BrIfXslt64I32
        | Opcode::BrIfXsgt64I8
        | Opcode::BrIfXsgt64I32
        | Opcode::BrIfXslteq64I8
        | Opcode::BrIfXslteq64I32
        | Opcode::BrIfXsgteq64I8
        | Opcode::BrIfXsgteq64I32
        | Opcode::BrIfXult64U8
        | Opcode::BrIfXult64U32
        | Opcode::BrIfXulteq64U8
        | Opcode::BrIfXulteq64U32
        | Opcode::BrIfXugt64U8
        | Opcode::BrIfXugt64U32
        | Opcode::BrIfXugteq64U8
        | Opcode::BrIfXugteq64U32
        | Opcode::XaddBrIfXneq64I32 => Width::Whole,

        _ => return None,
    })
}

/// Answers at what width one row reads the condition it branches or selects
/// on, absent where the row reads zero conditions.
///
/// [`Width::truth`] says what an answer of that width *means*; this says at
/// which width to ask. They are two statements because a row's condition is
/// read at times beside the row's own width, and one of the two families here
/// is exactly that case.
///
/// # The rule
///
/// **A condition is an operand, so a row reads it at the width the row
/// carries; a row that carries zero widths reads a whole register.** Both
/// halves of that sentence are load-bearing:
///
/// * `XSelect32` and `XSelect64` carry a width — [`width`] answers for them —
///   and their condition is read there. That is the first half, and it is the
///   one [`Width::truth`] was written for.
/// * `FSelect32`, `FSelect64` and `Vselect` carry zero widths. The number in
///   `FSelect32`'s name is the *precision of the three float slots around the
///   condition* and stays silent about the integer slot between them, which
///   [`crate::bank`] declares and this module's own [`width`] answers absent
///   for. A row that keeps every width keeps the condition's too, so the whole
///   register is read. `BrIf` and `BrIfNot` carry zero widths for the same
///   reason and are read the same way.
///
/// Coupling `FSelect32`'s condition to single precision would mean an integer
/// left by `Xshl64` above bit thirty-one decides one way when the values
/// chosen between are doubles and the other way when they are floats, which
/// is a rule every row leaves unstated and every reason leaves unsupported.
///
/// The width is derived from [`width`] rather than listed again, so the only
/// thing stated here is *which rows read a condition at all*. A row whose
/// width changes there changes here with it, and the two stay one table.
#[inline]
pub const fn condition(opcode: Opcode) -> Option<Width> {
    match opcode {
        Opcode::BrIf
        | Opcode::BrIfNot
        | Opcode::XSelect32
        | Opcode::XSelect64
        | Opcode::FSelect32
        | Opcode::FSelect64 => Some(match width(opcode) {
            Some(carried) => carried,
            None => Width::Whole,
        }),
        _ => None,
    }
}

/// Answers how much of its operand one extension reads, absent where the row
/// extends zero bits.
///
/// Six rows answer: `Zext8`, `Zext16`, `Zext32`, `Sext8`, `Sext16` and
/// `Sext32`. Every other row in the registry stays silent here, including
/// every narrow load — a load's extension is
/// [`crate::access::Value::Integer`]'s `signed` beside
/// [`crate::access::Access::width`], stated there because the bits come from
/// memory rather than from a register, and a second spelling of it here would
/// be a table beside a table.
///
/// # Beside the registry
///
/// [`width`] answers absent for these six by design: the number in `Zext32`
/// is the width of what it *writes*. How many low bits an extension *reads*
/// is this call's answer, and every machine reads it here — the Verilog
/// design's kept bits, the eBPF masks, the DPU's `sxtb`/`sxth`/`sxtw`, the
/// GPU's `cvt.s64.s8`, Wasm's `OP_I64_EXTEND8_S` and the host's byte counts
/// alike. A renamed row moves every machine with it.
#[inline]
pub const fn extension(opcode: Opcode) -> Option<Extension> {
    let (bits, signed) = match opcode {
        Opcode::Zext8 => (u8::BITS, false),
        Opcode::Zext16 => (u16::BITS, false),
        Opcode::Zext32 => (u32::BITS, false),
        Opcode::Sext8 => (u8::BITS, true),
        Opcode::Sext16 => (u16::BITS, true),
        Opcode::Sext32 => (u32::BITS, true),
        _ => return None,
    };
    Extension::narrower(bits, signed)
}

/// Answers how one row seats the value it leaves in an integer register, and
/// an absent answer for a row that leaves zero values narrower than that
/// register.
///
/// **This is the one statement of a narrow seating.** A narrow constant sits
/// sign filled, because `Xconst8` reads its field as
/// [`crate::immediate::Immediate::Signed`]; a narrow load sits zero filled,
/// because `XLoad8U32O32` declares [`crate::access::Value::Integer`]
/// unsigned. Both are eight-bit values in a sixty-four-bit register and the
/// two registers hold different numbers, so a comparison of the two at
/// [`Width::Low`] reads both seatings from here.
///
/// # The four sources
///
/// The format states a fill in four places:
///
/// * [`extension`] states it for six rows, as an [`Extension`];
/// * [`crate::access::Value::Integer`]'s `signed` states it for a narrow load,
///   as a `bool` beside a [`crate::access::Span`];
/// * [`Width::Low`] states it for the low half of the scalar table, as a
///   consequence of [`Width::answered`];
/// * [`crate::immediate::immediate`] states it for a constant, as an
///   [`crate::immediate::Immediate`].
///
/// This call answers all four as one [`Extension`], which derives
/// `PartialEq`, so the two sides of a narrow comparison are compared with
/// `==` and a caller writes zero rules of its own. That is
/// [`crate::transfer::Reach`]'s shape: one value in place of two `bool`s.
///
/// # What answers
///
/// Every row that leaves fewer than sixty-four defined bits in an integer
/// register, whether the bits came from another register, from memory, or from
/// an immediate field, read in that order because a row belongs to at most one
/// of them. A row that defines the whole register answers `None`, which is
/// every whole-width operation, `Xconst64`, `Xzero`, `Xone` and `Xmov`; so does
/// every row that writes zero integer registers.
#[must_use]
pub fn seated(opcode: Opcode) -> Option<Extension> {
    if opcode == Opcode::PacketDataRange {
        return self::narrower(8, false);
    }

    if let Some(crate::packet::Effects {
        action: crate::packet::Action::Read(read),
        ..
    }) = crate::packet::effects(opcode)
    {
        let bits = match read.width {
            crate::packet::ReadWidth::Octet => 8,
            crate::packet::ReadWidth::BigEndian16 => 16,
            crate::packet::ReadWidth::BigEndian32 => 32,
        };
        return self::narrower(bits, false);
    }

    if let Some(carried) = self::extension(opcode) {
        return Some(carried);
    }
    if let Some(access) = opcode.access() {
        let crate::access::Value::Integer { signed } = access.value else {
            return None;
        };
        let crate::access::Direction::Read = access.direction else {
            return None;
        };
        return self::narrower(access.width.bits(), signed);
    }
    if let Some(bits) = self::placed_bits(opcode) {
        let signed = matches!(
            crate::immediate::immediate(opcode),
            Some(crate::immediate::Immediate::Signed)
        );
        return self::narrower(bits, signed);
    }
    let carried = self::width(opcode)?;
    self::narrower(carried.bits(), false)
}

/// Answers the row that seats a register value the way `opcode` seats its own,
/// and an absent answer where the row seats every value at full width.
///
/// A lowering that has placed a narrow constant asks this of the
/// constant's row and gets the extension that seats the other operand to
/// match; a lowering that has loaded a narrow value asks this of the load's
/// row and gets the extension a constant of the same bits must be widened
/// through. Both directions are the same call over the same [`seated`], so the
/// two operands of a narrow comparison are always seated by one statement.
///
/// `seating_row(Xconst8)` is `Sext8` and `seating_row(XLoad8U32O32)` is
/// `Zext8`, and those two rows differ, which is exactly what a narrow
/// comparison of the two reads.
///
/// A row already seated the way it asks about answers itself, which is what
/// makes this safe to apply unconditionally: `seating_row(Sext8)` is `Sext8`.
#[must_use]
pub fn seating_row(opcode: Opcode) -> Option<Opcode> {
    let carried = self::seated(opcode)?;
    EXTENSION_ROWS
        .into_iter()
        .find(|row| self::extension(*row) == Some(carried))
}

/// Answers a seating narrower than the register, and an absent answer at the
/// register's own width or beyond it.
///
/// The one place the word *narrow* is settled, so a load of eight bytes and a
/// vector load of sixty-four stay silent here rather than claiming a fill over
/// bits they lack. Derived from [`Width::Whole`], because how wide a
/// whole register is has one statement in this format.
const fn narrower(bits: u32, signed: bool) -> Option<Extension> {
    Extension::narrower(bits, signed)
}

/// Answers how many bits of immediate one integer constant places, and an
/// absent answer for every other row.
///
/// Three statements are read and each is written once: [`crate::place`] says
/// which rows place a constant in an immediate field, [`crate::bank`] says
/// which register file the placed value lands in, and [`crate::wire`] says how
/// wide that field is. A width written here instead would be a fourth spelling
/// of a number the wire format already fixes, and a constant renumbered to a
/// different schema would leave it behind.
fn placed_bits(opcode: Opcode) -> Option<u32> {
    let crate::place::Placement::Immediate = crate::place::placement(opcode)?
    else {
        return None;
    };
    let &Some(crate::bank::Bank::Integer) =
        crate::bank::banks(opcode).slots().first()?
    else {
        return None;
    };
    let field =
        crate::wire::fields(opcode.operand_layout())
            .iter()
            .find(|field| {
                matches!(
                    field.operand,
                    crate::wire::WireOperand::Signed
                        | crate::wire::WireOperand::Unsigned
                )
            })?;
    u32::try_from(field.extent.width().bytes())
        .ok()?
        .checked_mul(u8::BITS)
}

/// Answers whether the integer register one row writes is left with zeroes
/// above bit thirty-one.
///
/// **This is the question a narrowing row is emitted to make true**: a
/// lowering that wants a value narrow reads here whether the row that wrote
/// it already left it narrow, and emits the narrowing only where it left it
/// wide.
///
/// # Where the answer comes from
///
/// The format states a zero fill in three places:
///
/// * [`Width::answered`] says a [`Width::Low`] row fills the register with
///   zeroes above its answer, which is every low row of the scalar table;
/// * [`Extension::extended`] says an unsigned extension does, and that a signed
///   one fills with its sign;
/// * [`crate::access::Value::Integer`]'s `signed` says whether a narrow load
///   does, and [`crate::access::Access::width`] says how far up the load
///   defines at all.
///
/// [`seated`] combines the three, and this call is one line over it, so the
/// combination stands in exactly one place.
///
/// # What `false` says
///
/// That the row leaves the zero fill unstated. A caller reads `false` and emits
/// the narrowing; a caller reads `true` and leaves it out. Absence of a promise
/// and an empty promise are one answer here, so this is a `bool`. A caller
/// that needs the difference between "fills with a sign" and "stays silent"
/// reaches [`seated`].
#[must_use]
pub fn zero_filled(opcode: Opcode) -> bool {
    self::seated(opcode).is_some_and(|carried| !carried.is_signed())
}

/// Answers how wide the value one row writes into the floating bank is,
/// absent where the row writes zero floating registers.
///
/// [`width`] is the *scalar integer* table and answers absent for a float
/// row, so the floating bank takes its width from this call, and every
/// machine reads it here instead of off the opcode's *name*.
///
/// # What this is for
///
/// It is the width [`Width::answered`] is asked at. A machine writing a
/// floating register reads how wide its answer is here and what the rest of
/// the register holds there, and holds both numbers elsewhere.
///
/// # What answers
///
/// Every row whose first slot names [`crate::bank::Bank::Float`], stores
/// aside, which is fifty-five of them: twenty-seven at single
/// precision, twenty-eight at double. The extra one is `Fmov`, which
/// [`crate::place::moves`] holds to carrying bits rather than a value, so the
/// whole slot arrives as it left and holds zero narrow spellings to pair
/// against. A store writes memory and zero registers, so its first slot is
/// the value it reads out rather than an answer, and it stays silent here.
///
/// The two families that are already stated elsewhere are read from there
/// rather than written again. A floating load's width is
/// [`crate::access::Access`]'s, and a conversion into the floating file states
/// its destination in [`crate::convert::Conversion::ToFloat`]; a second
/// spelling of either here would be a table beside a table.
pub fn precision(opcode: Opcode) -> Option<Width> {
    if let Some(crate::convert::Conversion::ToFloat { destination, .. }) =
        crate::convert::converted(opcode)
    {
        return Some(destination);
    }
    if let Some(access) = opcode.access() {
        let crate::access::Value::Float = access.value else {
            return None;
        };
        let crate::access::Direction::Read = access.direction else {
            return None;
        };
        return self::register_width(access.width);
    }
    Some(match opcode {
        Opcode::FConst32
        | Opcode::FSelect32
        | Opcode::F32FromF64
        | Opcode::BitcastFloatFromInt32
        | Opcode::FCopySign32
        | Opcode::Fadd32
        | Opcode::Fsub32
        | Opcode::Fmul32
        | Opcode::Fdiv32
        | Opcode::Fmaximum32
        | Opcode::Fminimum32
        | Opcode::Ftrunc32
        | Opcode::Ffloor32
        | Opcode::Fceil32
        | Opcode::Fnearest32
        | Opcode::Fsqrt32
        | Opcode::Fexp32
        | Opcode::Flog32
        | Opcode::Fsin32
        | Opcode::Fcos32
        | Opcode::Ftanh32
        | Opcode::Ferf32
        | Opcode::Fround32
        | Opcode::Fpow32
        | Opcode::F32FromF16
        | Opcode::F32FromBf16
        | Opcode::F32FromF8E4m3
        | Opcode::F32FromF8E5m2
        | Opcode::Fneg32
        | Opcode::Fabs32
        | Opcode::FExtractV32x4 => Width::Low,

        Opcode::Fmov
        | Opcode::FConst64
        | Opcode::FSelect64
        | Opcode::F64FromF32
        | Opcode::BitcastFloatFromInt64
        | Opcode::FCopySign64
        | Opcode::Fadd64
        | Opcode::Fsub64
        | Opcode::Fmul64
        | Opcode::Fdiv64
        | Opcode::Fmaximum64
        | Opcode::Fminimum64
        | Opcode::Ftrunc64
        | Opcode::Ffloor64
        | Opcode::Fceil64
        | Opcode::Fnearest64
        | Opcode::Fsqrt64
        | Opcode::Fexp64
        | Opcode::Flog64
        | Opcode::Fsin64
        | Opcode::Fcos64
        | Opcode::Ftanh64
        | Opcode::Ferf64
        | Opcode::Fround64
        | Opcode::Fpow64
        | Opcode::Fneg64
        | Opcode::Fabs64
        | Opcode::FExtractV64x2 => Width::Whole,

        _ => return None,
    })
}

/// Answers how wide the floating value one row reads is, absent where the row
/// reads zero floating registers.
///
/// The mirror of [`precision`]: that call is about the register a row
/// *writes*, this one about the floating operand it *reads*, and the two are
/// the same notion pointed in opposite directions. [`width`] is this question
/// over the integer file and answers absent for the floating one, so between
/// the three of them a row's operands and its answer are each stated once.
///
/// It differs from [`condition`]. That call is about the integer slot a select
/// or a branch reads, which is a third question again, and a floating
/// comparison reads zero conditions: it *produces* a truth from two floats.
///
/// # What answers
///
/// Seventy-one rows read a floating register, thirty-five at single precision
/// and thirty-six at double. A row that names the floating file only in the
/// slot it answers reads zero floating slots, which is a constant, a load, a
/// bitcast or a conversion *into* the file, and both extracts, whose operand is
/// a vector and whose lane geometry is [`crate::packed`]'s.
///
/// Four of the five families that answer are stated elsewhere and are read
/// from there rather than written again:
///
/// * a conversion out of the file states its operand as the source of
///   [`crate::convert::Conversion::ToInteger`], for sixteen rows;
/// * a floating store states it as the byte count of
///   [`crate::access::Access::width`], for eight;
/// * an insert into a vector lane states it as the lane's own
///   [`crate::packed::Lane::bytes`], for two;
/// * and a row that reads the file at the precision it answers states it as
///   [`precision`] already, for thirty-one — every floating operation, the two
///   selects, and the move, which carries a slot's bits whole.
///
/// The fourteen rows left are the table, because the table alone in the
/// registry names their operand. Eight are the comparisons and two are the
/// bitcasts out of the file: all ten write the integer file, so [`precision`]
/// is silent for them, and [`width`] is silent too because what they read is
/// a fraction of a number. Two are `F32FromF64` and `F64FromF32`, which exist
/// to change precision and so read the file at the other width from the one
/// they answer — the one pair for which reading [`precision`] would be
/// exactly wrong.
///
/// The last two are `VSplatF32` and `VSplatF64`: they write the vector file, so
/// [`precision`] is silent, and unlike every insert they declare zero lanes,
/// so [`crate::packed`] is silent too. A splat reads one scalar and
/// repeats it, so what it reads is a precision rather than a lane, and it is
/// stated here beside the rest.
pub fn operand_precision(opcode: Opcode) -> Option<Width> {
    if let Some(crate::convert::Conversion::ToInteger { source, .. }) =
        crate::convert::converted(opcode)
    {
        return Some(source);
    }
    if let Some(access) = opcode.access() {
        let crate::access::Value::Float = access.value else {
            return None;
        };
        return match access.direction {
            crate::access::Direction::Read => None,
            crate::access::Direction::Write
            | crate::access::Direction::ReadModifyWrite => {
                self::register_width(access.width)
            }
        };
    }
    if !self::reads_the_floating_bank(opcode) {
        return None;
    }
    if let Some(lane) = opcode.packed() {
        return self::at_bytes(lane.bytes);
    }
    Some(match opcode {
        Opcode::BitcastIntFromFloat32
        | Opcode::Feq32
        | Opcode::Fneq32
        | Opcode::Flt32
        | Opcode::Flteq32
        | Opcode::F64FromF32
        | Opcode::F16FromF32
        | Opcode::Bf16FromF32
        | Opcode::F8E4m3FromF32
        | Opcode::F8E5m2FromF32 => Width::Low,

        Opcode::BitcastIntFromFloat64
        | Opcode::Feq64
        | Opcode::Fneq64
        | Opcode::Flt64
        | Opcode::Flteq64
        | Opcode::F32FromF64 => Width::Whole,

        _ => return self::precision(opcode),
    })
}

/// Answers whether one row reads a floating register through a slot other
/// than the one it answers in.
///
/// The first slot is what a row answers and the slots after it are what it
/// reads, which is [`crate::bank::Banks`]'s own indexing, so the question is
/// asked by splitting the declaration rather than by comparing an index
/// against a number written here. The one shape where the first slot is read
/// rather than written is an access, and [`operand_precision`] answers that
/// from [`crate::access::Access`] before it reaches this.
fn reads_the_floating_bank(opcode: Opcode) -> bool {
    let named = crate::bank::banks(opcode);
    let Some((_answered, read)) = named.slots().split_first() else {
        return false;
    };
    read.iter()
        .flatten()
        .any(|bank| matches!(bank, crate::bank::Bank::Float))
}

/// Answers which width covers one count of bytes, absent where both widths miss
/// it.
///
/// The comparison is against [`Width::bits`] rather than against a pair of byte
/// counts written here, so the two widths keep one spelling of how large each
/// is. A count both widths miss answers absent rather than the nearer of
/// the two: a floating access two bytes wide is a row outside this format,
/// and answering [`Width::Low`] for one would be inventing a precision
/// for it.
fn at_bytes(bytes: u8) -> Option<Width> {
    let named = u32::from(bytes) * u8::BITS;
    [Width::Low, Width::Whole]
        .into_iter()
        .find(|width| width.bits() == named)
}

/// Answers the register width one access span lands in, absent where every
/// register is of another width.
///
/// A closed walk over [`crate::access::Span`], which is the closed name the
/// access column carries. The overflow the byte-count form has to guard
/// against stays out of this walk: a span names seven values and the widest is
/// sixty-four bytes.
///
/// This answers the narrower question of the two: a span that *is* a register
/// width. `One` and `Two` fit inside a register and lie outside the two
/// widths this format names, so they answer absent here and `true` to
/// [`fits_register`]. A caller asking "does a scalar carry this" wants that
/// one; a caller asking "which width does this land at" wants this.
#[must_use]
pub fn register_width(span: crate::access::Span) -> Option<Width> {
    [Width::Low, Width::Whole]
        .into_iter()
        .find(|width| width.bits() == span.bits())
}

/// Answers whether one access span is one a scalar register carries.
///
/// **This is the narrowing a scalar call wants.** A span names seven widths
/// and four of them fit a register, so a call written for scalar accesses
/// reads this first.
///
/// [`crate::access::Span`] stays one name because fifty scalar rows and six
/// vector rows carry `Eight` between them, so the two sets overlap and this
/// call is the narrowing under its one name.
///
/// Derived from [`Width::Whole`] rather than from a byte count written here,
/// because how wide a whole register is has one statement in this format and
/// a second one here would be the table beside a table this crate exists to
/// remove.
#[must_use]
pub fn fits_register(span: crate::access::Span) -> bool {
    span.bits() <= Width::Whole.bits()
}
