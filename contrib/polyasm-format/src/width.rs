//! At what width one scalar integer row reads its operands.
//!
//! PolyASM carries every integer operation twice. `Xadd32` reads the low word
//! of each operand, adds them there so a carry out of bit thirty-one is lost,
//! and fills the register with zeros above the sum. `Xadd64` is the whole
//! register. They are two instructions and not one instruction at two sizes,
//! and only the spelling of the name separates them.
//!
//! **The width is the opcode's**, the way the address width in
//! [`crate::access`] is: not the container's, which would make a program one
//! width throughout, and not the emitting machine's register file, which would
//! let the machine that lowers a program decide what its arithmetic means.
//!
//! # Why this is beside the registry and not in each machine
//!
//! Every machine in this tree needed the answer and four of them wrote it
//! down again. The eBPF lowering carries the split as `ALU32` against
//! `ALU64`, the interpreter as `wide(low(a) op low(b))` against the plain
//! operation, and the Verilog design carries it nowhere at all: it writes
//! every arithmetic row at the file's width, so `Xadd32` and `Xadd64` are the
//! same line and the design answers a different number from every other
//! machine wherever an operand carries anything above bit thirty-one, or a
//! carry reaches bit thirty-two, or an operand is negative. Six families
//! collapse that way and every fixture beside them passes, because a fixture
//! whose operands are small cannot tell the two apart.
//!
//! That is what a table beside a registry costs when nothing writes it at
//! all. A machine reads the answer here, and a machine that reaches for it
//! gets the registry's answer or none.
//!
//! # What answers and what does not
//!
//! A row answers when it reads integer operands at a stated width. The
//! thirty-two-bit and sixty-four-bit arithmetic rows remain paired.
//! `Bswap16` additionally reads exactly sixteen bits and reverses their two
//! bytes. It writes that value with zeroes in bits sixteen through sixty-three;
//! source bits above fifteen and the previous destination do not survive.
//!
//! # The two refusals this refused to answer for
//!
//! `Xadd32UoverflowTrap` and `Xadd64UoverflowTrap` were the last pair to
//! arrive, and [`crate::fault`] is what found them: it declares that they
//! refuse on a carry out of the top bit, and **which bit that is, is this
//! call's answer**. They had none. A machine writing the check had to decide
//! for itself whether the carry it watched came out of bit thirty-one or bit
//! sixty-three, and the two rows are otherwise declared identically to
//! `Xadd32` and `Xadd64` down to the last column — so the only thing that
//! could have told it was the spelling of the name.
//!
//! That is the same silence the fifty-two branches were in, and it was found
//! the same way: a judge in another module asked this one a question it had
//! not been asked before.
//!
//! # The fifty-two branches this refused to answer for
//!
//! Ninety-six rows answered here and the fifty-two `BrIfX*` spellings did
//! not, though each of them reads two integer operands and compares them at a
//! width its name states. [`condition`] answers for `BrIf`, `BrIfNot` and the
//! four selects, and a machine reaching here for `BrIfXslt32` got absence —
//! so the width of a fused compare-and-branch was named nowhere in the
//! format, and every interpreter and lowering that writes one narrowed the
//! operands itself, one arm at a time, off the spelling of the row.
//!
//! That is the same silence the six extensions were in before [`extension`],
//! and it is worse in one way: `BrIfXslt32` and `BrIfXslt64` are one mutation
//! apart, they take opposite branches whenever an operand carries anything
//! above bit thirty-one, and no judge that reads the format could hold either
//! of them to anything.
//!
//! They answer now, twenty-six low and twenty-six whole, and the pairing
//! guard covers them the way it covers the arithmetic half.
//!
//! # Two answers that follow from the width
//!
//! A shift count past the width and a divisor of zero are both questions the
//! width settles. With them unstated here each machine answers privately: two
//! interpreters mask a shift count by reaching for Rust's `wrapping_shl`, one
//! refuses a zero divisor as `Unsupported` under a message about register
//! files, another refuses it as `InvalidData`, and the Verilog design masks
//! nothing at all because Verilog's `<<` takes its right operand at face
//! value. A judge that simulates that design then holds itself back from
//! asking at either place, and its denominator shrinks for a reason that
//! belongs to the silence here and not to the design.
//!
//! [`Width::shift_count`] and [`Width::divisor`] are those two answers. They
//! are calls, so a machine reads the meaning itself and holds no number of
//! its own to combine.
//!
//! A row answers `None` where the question does not apply, and there are
//! three kinds. A conversion states its width in its *result* and not in what
//! it reads, so `Zext32` and `Sext16` name no operand width
//! here. A move, a constant, a transfer and a memory access read no arithmetic
//! operand at all. A float or vector row reads a bank this says nothing
//! about, and the lane geometry those carry is [`crate::packed`]'s to answer.
//!
//! # What a row writes, and not only what it reads
//!
//! [`width`], [`condition`] and everything derived from them are about
//! operands. Two answers here are about the register a row *writes*, and they
//! are here because the width is the same notion in both directions.
//!
//! [`Width::answered`] says what a narrow answer leaves in the rest of the
//! register it writes, for every bank at once, and [`precision`] says how
//! wide a floating row's answer is, which is the width that call is asked at.
//! Together they are the sentence five machines had each written privately
//! and none of which the format stated, which is why the floating bank's
//! upper half read back differently from every one of them.
//!
//! # The floating file, read as well as written
//!
//! [`precision`] closed the answer side and left the operand side open, and
//! the same five machines carried a private width there too — one per
//! comparison and one per bitcast, each read off the opcode's spelling. So a
//! floating comparison had no stated operand width anywhere, and `Feq32` and
//! `Feq64` were one mutation apart with every judge in this crate green.
//!
//! [`operand_precision`] is that answer. It stands to the floating file as
//! [`width`] stands to the integer one: what a row *reads*, opposite what
//! [`precision`] says a row writes.
//!
//! # The six rows [`width`] refuses
//!
//! `Zext8`, `Zext16`, `Zext32`, `Sext8`, `Sext16` and `Sext32` state their
//! width in what they *write*, which is why [`width`] answers absent for them
//! and says so. How many low bits each one *reads* is a different question,
//! and until [`extension`] it was answered in no call this registry had —
//! only in the spelling of the name. Six machines parsed that spelling, each
//! writing its own bit counts and masks beside it, and no judge that reads
//! the format could hold any of the six to anything, because the format
//! stated nothing for them to disagree with.
//!
//! [`Extension`] is the answer, and it is not a [`Width`]: an extension reads
//! eight bits or sixteen as readily as thirty-two, and it carries whether the
//! highest bit it read fills the register above itself. [`Extension::extended`]
//! is [`Width::answered`] for the one family whose fill is not always zero.
//!
//! # The four fills, and the day they were four
//!
//! Everything above states a fill for one family and states it in that
//! family's own type. [`extension`] answers an [`Extension`], a narrow load
//! answers a `bool` beside a [`crate::access::Span`], the low half of the
//! scalar table answers a [`Width`], and a constant answers an
//! [`crate::immediate::Immediate`]. Four types, so no two of them could be
//! compared, so no judge could ask whether two rows seated one width the same
//! way — and two of them did not. A narrow constant sat sign filled and a
//! narrow value sat zero filled, and every `icmp eq i8` of two guest images
//! answered false.
//!
//! [`zero_filled`] was written to close that and did not, and the reason is
//! two counts. Nothing in this tree imports it or calls it: **zero of both**,
//! against seven imports of [`extension`], twelve of [`condition`], sixteen of
//! [`precision`] and four of [`operand_precision`]. And its codomain is a
//! `bool` whose `false` covers "fills with a sign" and "states no fill at all"
//! alike, so `Xconst8`, `Sext8`, `Xmov` and `Nop` are one answer there and the
//! disagreement is outside what it can say.
//!
//! [`seated`] is the answer: one call, one type, over all four families, so
//! the two sides of a narrow comparison are compared with `==` and no caller
//! writes a rule. [`zero_filled`] is derived from it and keeps its meaning.
//! A hundred and forty-four rows seat, thirty-two with a sign and a hundred
//! and twelve with zeroes, and that hundred and twelve is [`zero_filled`]'s
//! own count held against it in this module's tests.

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
    /// are. Nothing of what the register held before survives a write to it,
    /// in any bank, at any precision.
    ///
    /// # Why this is a sentence about the whole register file
    ///
    /// The format states the sign of a narrow answer in three places and the
    /// fill in none of them.
    /// [`crate::access::Value::Integer::signed`] says whether a narrow load
    /// extends the sign it read; [`crate::packed::Lane::signed`] says the
    /// same of a lane crossing into a wider register, and answers `None` for
    /// a lane that widens nothing; [`crate::access::Value::Float`] carries no
    /// sign at all, on the ground that "a float is not extended". Every one
    /// of those says what happens when a sign *is* named and leaves the case
    /// with no sign to whoever reads it. **Absence of a sign is not absence of
    /// an answer**, and this is the answer: zeroes.
    ///
    /// It cost a value. `polytime-machine-host` blended whole floating slots
    /// for `FSelect32`, so whatever sat above the arm it took travelled with
    /// it; `polytime-backend-interpret`, `polytime-machine-gpu`,
    /// `polytime-machine-dpu` and `polytime-machine-wasm` each filled the
    /// half above with zeroes, and each of the four had written that down
    /// privately or reached it through an instruction of its own that
    /// happened to fill that way. Four against one at five probes, and no
    /// sentence anywhere to hold either to, so a judge running two of them
    /// recorded the difference as unsettled rather than judging it.
    ///
    /// The integer bank was never in doubt and is the same sentence:
    /// [`Width::Low`] already says a low row's result is "filled from a zero
    /// above bit thirty-one", which is this call at that width. Stating it
    /// once here is what keeps `XSelect32` and `FSelect32` answering by one
    /// rule instead of two.
    ///
    /// # Why it is not [`Width::narrowed`] under a second name
    ///
    /// They agree on every value and they are two statements.
    /// [`Width::narrowed`] says which bits of an *operand* a row reads;
    /// this says which bits of the *register it writes* the row defines.
    /// A format that left the half above a narrow answer alone, or carried
    /// what the source held there, would change this one and not that one.
    /// The body is derived from [`Width::narrowed`] so no mask is written
    /// twice, exactly the way [`Width::signed`] derives from it.
    #[inline]
    pub const fn answered(self, computed: u64) -> u64 {
        self.narrowed(computed)
    }

    /// Answers how far a shift of this width moves, for the count named.
    ///
    /// **A shift count is read modulo the width**, so a row told to move its
    /// operand by thirty-two moves a low row by nothing and a whole row by
    /// thirty-two. That is not a convention this module invents: it is what
    /// every interpreter in this tree performs, by reaching for
    /// Rust's `wrapping_shl` and `wrapping_shr`, which mask exactly this way.
    /// A machine lowering to a target that shifts a value to zero at a count
    /// past its width reads this and masks; without it such a machine has
    /// nothing to read and no reason to mask, and a judge asking what a row
    /// means at such a count holds itself back from asking at all.
    /// The count is taken from the whole register the operand names, because
    /// the mask leaves at most six bits and every bit above them is dropped
    /// whichever half of the register it sat in. Those six live in the lowest
    /// byte, which is why the answer is read out of that byte and no
    /// narrowing conversion is performed that could fail.
    #[inline]
    pub const fn shift_count(self, count: u64) -> u32 {
        let [taken, ..] = (count & (u64::from(self.bits()) - 1)).to_le_bytes();
        u32::from(taken)
    }

    /// Answers one value read as a signed number of this width.
    ///
    /// The sibling of [`Width::narrowed`]: that one says which bits a row
    /// reads and this one says what those bits are worth where the row reads
    /// them as signed. A low row's top bit is bit thirty-one and not bit
    /// sixty-three, and a machine that reached for the register's own sign
    /// answered a positive number for every negative thirty-two-bit operand.
    #[inline]
    pub const fn signed(self, value: u64) -> i64 {
        let slack = u64::BITS - self.bits();
        (self.narrowed(value) << slack).cast_signed() >> slack
    }

    /// Answers the divisor one division of this width names, absent at zero.
    ///
    /// **A division by zero is not a value**: the answer is absent, and a
    /// machine that reads absence here refuses the step rather than choosing
    /// a number. Both interpreters in this tree refuse it, and eBPF's
    /// own answer (zero from a divide, the dividend from a remainder) is
    /// eBPF's and belongs to the machine that emulates eBPF, not to PolyASM.
    ///
    /// The divisor is [`Width::narrowed`] first, because zero at one width is
    /// not zero at the other: a divisor of `0x1_0000_0000` divides a whole
    /// row and is zero to a low one.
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
    /// Three machines each answered this for themselves and no two agreed.
    /// eBPF tests a thirty-two-bit condition with `JMP32` and a whole one
    /// with `JMP`, which is this sentence. `polytime-machine-host` compared
    /// against zero at thirty-two bits whatever the row, so a whole row whose
    /// condition lived only above the low word took the arm it was not
    /// supposed to. `polytime-backend-interpret` compared the whole register
    /// whatever the row, so a thirty-two-bit row took the other one. A judge
    /// running both machines against the same record answered six places
    /// where they parted, all six at a condition empty in its low word and
    /// set above it, and none of the three readings was written down
    /// anywhere. It is written here now and every machine reads it from here.
    #[inline]
    pub const fn truth(self, condition: u64) -> bool {
        self.narrowed(condition) != 0
    }
}

/// How many low bits one extension reads, and whether it reads them signed.
///
/// An extension additionally carries whether the source sign fills the
/// result. Its source may be eight bits, which no arithmetic row reads,
/// so an extension carries a bit count of its own,
/// and the sign beside it, because the two together are one sentence — the
/// same operand read as a signed number or an unsigned one is two different
/// registers afterwards, and neither number means anything without the other.
///
/// # Why the answer is what a row *reads*
///
/// [`width`] refuses these six rows because the number in their name is the
/// width of what they *write* — a `Zext32` writes a whole register whose top
/// half is zero, and calling it a thirty-two-bit operation is what made three
/// lowerings treat its operand as a low word. This says the other half: how
/// much of the operand survives. That is the number every machine needs and
/// the one no call in this registry had.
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
    /// **The constructor this type did not have.** Every [`Extension`] in
    /// this crate came out of the registry — [`extension`] reads one off an
    /// opcode — so a consumer holding a width from anywhere else could not
    /// ask for the matching cut at all. That is the root of the fault
    /// [`crate::executable::ScalarType::bits`] documents: the only place a
    /// consumer could have derived a narrow ABI argument's mask from was
    /// unreachable, so `polytime-core` wrote `0xff`, `0xffff` and
    /// `0xffff_ffff` beside its own copy of the match instead. Four machines
    /// had already done the same, which [`Extension::mask`] records.
    ///
    /// Absent at the register's own width and beyond. An extension is what a
    /// row leaves *above* the bits it read, and a value filling the register
    /// leaves nothing above itself; a caller holding a whole-width value is
    /// not asking a question with a wrong answer, it is asking one with no
    /// answer. Derived from [`Width::Whole`], because how wide a whole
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
    /// directly. The division is performed here so that no machine writes the
    /// bits-to-bytes conversion itself.
    #[inline]
    pub const fn bytes(self) -> u32 {
        self.bits / u8::BITS
    }

    /// Answers whether the top bit read fills the register above itself.
    ///
    /// Read as a question rather than as a sign so a machine picks between
    /// two spellings without holding a name, the way [`Width::is_narrowed`]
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
    /// mask and the bit count cannot say different things.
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
    /// family whose fill is not always zero: an unsigned extension leaves
    /// zeroes above the bits it read and a signed one leaves copies of the
    /// highest bit it read. Both halves are derived from
    /// [`Extension::narrowed`] and [`Extension::bits`], so no mask and no
    /// shift distance is written twice.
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
/// `None` where the row states no such width, which is every conversion,
/// every move, every constant, every transfer, every access and every row of
/// the float and vector banks. See this module's own documentation for why
/// each of those says nothing here rather than saying sixty-four.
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

/// Answers at what width one row reads the condition it tests, absent where
/// the row tests no condition.
///
/// [`Width::truth`] says what an answer of that width *means*; this says at
/// which width to ask. They are two statements because a row's condition is
/// not always read at the row's own width, and one of the two families here
/// is exactly that case.
///
/// # The rule
///
/// **A condition is an operand, so a row reads it at the width the row
/// carries; a row that carries no width reads a whole register.** Both halves
/// of that sentence are load-bearing:
///
/// * `XSelect32` and `XSelect64` carry a width — [`width`] answers for them —
///   and their condition is read there. That is the first half, and it is the
///   one [`Width::truth`] was written for.
/// * `FSelect32`, `FSelect64` and `Vselect` carry none. The number in
///   `FSelect32`'s name is the *precision of the three float slots around the
///   condition* and says nothing about the integer slot between them, which
///   [`crate::bank`] declares and this module's own [`width`] refuses to answer
///   for. A row that narrows nothing narrows the condition either, so the whole
///   register is read. `BrIf` and `BrIfNot` carry no width for the same reason
///   and are read the same way.
///
/// Coupling `FSelect32`'s condition to single precision would mean an integer
/// left by `Xshl64` above bit thirty-one decides one way when the values
/// chosen between are doubles and the other way when they are floats, which
/// is a rule no row states and no reason supports.
///
/// # What the machines answered before this existed
///
/// Five of them, and they made three answers. `polytime-machine-host`,
/// `polytime-machine-gpu` and `polytime-machine-dpu` narrowed a float
/// select's condition to its low word; `polytime-backend-interpret` and
/// `polytime-machine-wasm` read the whole register.
/// `polytime-machine-wasm` read the whole register for `XSelect32` as well,
/// which contradicts the first half of the rule above and was the one place a
/// machine disagreed with [`Width::truth`] after that was written.
/// `polytime-machine-verilog` and `polytime-machine-ebpf` have no float bank
/// and refuse the row, so they were never asked.
///
/// The width is derived from [`width`] rather than listed again, so the only
/// thing stated here is *which rows test a condition at all*. A row whose
/// width changes there changes here with it, and no second table can drift
/// away from the first.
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
/// extends nothing.
///
/// Six rows answer: `Zext8`, `Zext16`, `Zext32`, `Sext8`, `Sext16` and
/// `Sext32`. Every other row in the registry says nothing here, including
/// every narrow load — a load's extension is
/// [`crate::access::Value::Integer`]'s `signed` beside
/// [`crate::access::Access::width`], stated there because the bits come from
/// memory and not from a register, and a second spelling of it here would be
/// a table beside a table.
///
/// # Why this is beside the registry and not in each machine
///
/// It was in each machine, and in nothing else. [`width`] refuses these six
/// by design and says why: the number in `Zext32` is the width of what it
/// *writes*. So how many low bits an extension *reads* was said in no call
/// this registry has — only in the spelling of the name — and six machines
/// each parsed that spelling for it:
///
/// * `polytime-machine-verilog` wrote `Zext8 | Sext8 => 8` in a private `kept`;
/// * `polytime-machine-ebpf` wrote `0xff` against `0xffff` in one arm and
///   `Sext8 => 8` in the next;
/// * `polytime-machine-dpu` wrote `sxtb`/`sxth`/`sxtw` beside `u8::MAX`,
///   `u16::MAX`, `u32::MAX`;
/// * `polytime-machine-gpu` wrote `cvt.s64.s8` beside `0xff`;
/// * `polytime-machine-wasm` wrote `OP_I64_EXTEND8_S` beside `0xff`;
/// * `polytime-machine-host` wrote a byte count and a `bool` per row.
///
/// `polytime-backend-pulley` carried a seventh, as three byte-count constants
/// whose own documentation said they existed because "the extension steps are
/// named by the width they keep".
///
/// Seven readings of one sentence the format never made, which is the shape
/// [`crate::bank`] and the rest of this module stand beside the registry to
/// remove. A spelling is not a statement: `Sext16` renamed to `Sext32` in the
/// registry changes what six machines emit and no judge in this tree that
/// reads the format would notice, because the format states nothing about it
/// to disagree with.
///
/// It also cost a judge. `polytime-machine-verilog`'s simulation census walks
/// the rows [`width`] answers for and judges them through `iverilog`; these
/// six the design spells and that census could not reach, because reaching
/// them meant the judge parsing the same name the machine parsed, which is
/// the one thing a judge beside a registry must not do. They were nailed down
/// as a hole instead. This is what closes it.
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

/// The six rows that state a seating and nothing else.
///
/// Not a second table of what an extension reads: [`extension`] is that, and
/// this is only the list of rows it answers for, held equal to a walk of the
/// whole tag space in this module's own tests. Six entries so [`seating_row`]
/// searches six rows and not sixty-five thousand.
const EXTENSION_ROWS: [Opcode; 6] = [
    Opcode::Zext8,
    Opcode::Zext16,
    Opcode::Zext32,
    Opcode::Sext8,
    Opcode::Sext16,
    Opcode::Sext32,
];

/// Answers how one row seats the value it leaves in an integer register, and
/// nothing for a row that leaves no value narrower than that register.
///
/// **This is the one statement four families were each making privately**, and
/// the day it did not exist cost every `icmp eq i8` in two guest images a
/// false answer. A narrow constant sat sign filled, because `Xconst8` reads
/// its field as [`crate::immediate::Immediate::Signed`]; the narrow value it
/// was compared against sat zero filled, because `XLoad8U32O32` declares
/// [`crate::access::Value::Integer`] unsigned. Both are eight-bit values in a
/// sixty-four-bit register and the two registers hold different numbers, so a
/// comparison at [`Width::Low`] answered false at every value with bit seven
/// set: `0xffff_ffff` against `0x0000_00ff`.
///
/// # Why nothing in this crate could have caught that
///
/// Because the two seatings were never one answer. The format states a fill in
/// four places and each of them is free of the other three:
///
/// * [`extension`] states it for six rows, as an [`Extension`];
/// * [`crate::access::Value::Integer`]'s `signed` states it for a narrow load,
///   as a `bool` beside a [`crate::access::Span`];
/// * [`Width::Low`] states it for the low half of the scalar table, as a
///   consequence of [`Width::answered`];
/// * [`crate::immediate::immediate`] states it for a constant, as an
///   [`crate::immediate::Immediate`], which is a third spelling again.
///
/// Four spellings of one notion cannot be compared, so no judge could ask
/// whether two of them agreed. [`zero_filled`] was written to close exactly
/// this and did not: it reduces all four to one `bool` whose `false` means
/// *"states no zero fill"* and not *"states a sign fill"*, so `Xconst8` and
/// `Sext8` and `Xmov` and `Nop` are one answer there. A judge holding that
/// `bool` cannot tell a row that fills with a sign from a row that fills with
/// nothing, which is the whole of the question.
///
/// It is the same shape [`width`] was in before [`extension`]: a call that
/// refuses six rows by design, no second call to ask, and six machines
/// therefore reading the spelling of the name. The frontend that shipped the
/// fault read the *source language's* type for the value side and the
/// *registry's* field reading for the constant side, which are two statements,
/// and nothing existed to make them one.
///
/// # What this being one call buys
///
/// [`Extension`] derives `PartialEq`, so the two sides are compared with `==`
/// and a caller writes no rule of its own. That is [`crate::transfer::Reach`]'s
/// shape: two `bool`s that could disagree replaced by one value that cannot.
///
/// # What answers
///
/// Every row that leaves fewer than sixty-four defined bits in an integer
/// register, whether the bits came from another register, from memory, or from
/// an immediate field, read in that order because a row belongs to at most one
/// of them. A row that defines the whole register answers `None`, which is
/// every whole-width operation, `Xconst64`, `Xzero`, `Xone` and `Xmov`; so does
/// every row that writes no integer register at all.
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
/// and nothing where the row seats nothing narrow.
///
/// **The call the four patched sites of the LLVM lane needed and did not
/// have.** A lowering that has placed a narrow constant asks this of the
/// constant's row and gets the extension that seats the other operand to
/// match; a lowering that has loaded a narrow value asks this of the load's
/// row and gets the extension a constant of the same bits must be widened
/// through. Both directions are the same call over the same [`seated`], so the
/// two operands of a narrow comparison cannot be seated by two statements.
///
/// `seating_row(Xconst8)` is `Sext8` and `seating_row(XLoad8U32O32)` is
/// `Zext8`, and those two rows being different is the fault, stated as a value
/// a judge can read.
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

/// Answers a seating narrower than the register, and nothing at the register's
/// own width or beyond it.
///
/// The one place the word *narrow* is settled, so a load of eight bytes and a
/// vector load of sixty-four say nothing here rather than claiming a fill over
/// bits they do not have. Derived from [`Width::Whole`], because how wide a
/// whole register is has one statement in this format.
const fn narrower(bits: u32, signed: bool) -> Option<Extension> {
    Extension::narrower(bits, signed)
}

/// Answers how many bits of immediate one integer constant places, and nothing
/// for every other row.
///
/// Three statements are read and none is written again: [`crate::place`] says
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
/// **This is the question a narrowing row is emitted to make true**, and
/// before this call nothing in the format answered it, so every lowering that
/// wanted a value narrow emitted the narrowing whether or not the value
/// already was. A shipped object counted at that: of eighty-one `Zext32` rows
/// in one lane's guest records, seventy-six read and wrote one slot, and
/// fifty-one of those seventy-six read a slot whose last whole write came out
/// of a thirty-two-bit answer — a row that could not change a bit. The other
/// lane counted the same shape at four hundred and forty-four of one thousand
/// two hundred and ninety-six. The rows are not the machine's: one emitter
/// wrote both objects, and it wrote what it was handed.
///
/// # Why the format is where the answer belongs
///
/// It is stated here already, in three places, and stated as a *consequence*
/// rather than as something askable:
///
/// * [`Width::answered`] says a [`Width::Low`] row fills the register with
///   zeroes above its answer, which is every low row of the scalar table;
/// * [`Extension::extended`] says an unsigned extension does, and that a signed
///   one does not;
/// * [`crate::access::Value::Integer`]'s `signed` says whether a narrow load
///   does, and [`crate::access::Access::width`] says how far up the load
///   defines at all.
///
/// A lowering could reach all three and combine them, and none of the four
/// frontends in this tree did — combining them means holding the format's
/// three sentences at once, which is the reading this module stands beside
/// the registry to stop each caller from doing privately. So the combination
/// is here, derived from those same three calls, and no fourth table states
/// it.
///
/// # What `false` says
///
/// That the row does not *state* a zero fill, never that it leaves something
/// above bit thirty-one. A caller reads `false` and emits the narrowing,
/// which is what every caller does today and is never wrong; a caller reads
/// `true` and may leave it out. That asymmetry is why this is a `bool` and
/// not an [`Option`]: absence of a promise and a promise of nothing are one
/// answer here, and both mean the same thing to the only reader there is.
///
/// # Why this is now one line over [`seated`]
///
/// It used to walk the same four families itself, and that is what made it
/// unable to catch the fault [`seated`] documents: a `bool` collapses "fills
/// with a sign" and "states nothing" into one `false`, so this call is blind
/// to the difference between `Xconst8` and `Xmov` by construction. It is kept
/// because the question it asks — *may a lowering leave a narrowing out* — is
/// a real one and is answered correctly by the collapse. It is derived rather
/// than restated so that the collapse happens in exactly one place and a
/// caller that needs the difference reaches [`seated`] instead.
#[must_use]
pub fn zero_filled(opcode: Opcode) -> bool {
    self::seated(opcode).is_some_and(|carried| !carried.is_signed())
}

/// Answers how wide the value one row writes into the floating bank is,
/// absent where the row writes no floating register.
///
/// [`width`] refuses this question by design: it is the *scalar integer*
/// table, and a float row reads a bank it says nothing about. That refusal
/// left the floating bank with no width of its own anywhere, and five
/// machines each carried a private one — `Width::Single` against
/// `Width::Double` in `polytime-machine-gpu` and `polytime-machine-dpu`,
/// `Kind::F32` against `Kind::F64` in `polytime-machine-wasm`,
/// `Precision::Narrow` against `Precision::Wide` in
/// `polytime-backend-interpret`, and in `polytime-machine-host` nothing at
/// all, which is how its floating select came to blend whole slots at both
/// spellings. Every one of those is read off the opcode's *name*, which
/// [`crate::bank`] is beside the registry to stop.
///
/// # What this is for
///
/// It is the width [`Width::answered`] is asked at. A machine writing a
/// floating register reads how wide its answer is here and what the rest of
/// the register holds there, and holds neither number itself.
///
/// # What answers and what does not
///
/// Every row whose first slot names [`crate::bank::Bank::Float`] and that is
/// not a store, which is fifty-five of them: twenty-seven at single
/// precision, twenty-eight at double. The extra one is `Fmov`, which
/// [`crate::place::moves`] holds to carrying bits and not a value, so the
/// whole slot arrives as it left and there is no narrow spelling of it to
/// pair against. A store writes memory and no register, so its first slot is
/// the value it reads out and not an answer, and it says nothing here.
///
/// The two families that are already stated elsewhere are read from there and
/// not written again. A floating load's width is [`crate::access::Access`]'s,
/// and a conversion into the floating file states its destination in
/// [`crate::convert::Conversion::ToFloat`]; a second spelling of either here
/// would be a table beside a table.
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
/// reads no floating register.
///
/// The mirror of [`precision`]: that call is about the register a row
/// *writes*, this one about the floating operand it *reads*, and the two are
/// the same notion pointed in opposite directions. [`width`] is this question
/// over the integer file and refuses to answer it here by design, so between
/// the three of them a row's operands and its answer are each stated once.
///
/// It is not [`condition`]. That call is about the integer slot a select or a
/// branch tests, which is a third question again, and a floating comparison
/// tests nothing: it *produces* a truth from two floats.
///
/// # What the machines answered before this existed
///
/// Five of them, each off the opcode's spelling, which is what
/// [`crate::bank`] and this module stand beside the registry to stop.
/// `polytime-machine-host` carries a `bool` beside every ordering in
/// `floating_comparison` and another beside `Single::ToBits`,
/// `polytime-machine-gpu` and `polytime-machine-dpu` write
/// `compare(_, Width::Single)` against `compare(_, Width::Double)` and a
/// `width` inside their bitcast shapes, `polytime-backend-interpret` writes
/// `Precision::Narrow` against `Precision::Wide` in its comparison table and
/// again in `bitcast_precision`, and `polytime-machine-wasm` writes
/// `Kind::F32` against `Kind::F64` in the rule for each comparison.
///
/// Nothing in the format said which of the two was right, and that silence is
/// what made `Feq32` and `Feq64` one mutation apart with every judge in this
/// crate green: the two rows declare one operand schema, one bank list, one
/// immediate reading, no access and no conversion, so swapping them changed
/// no sentence the format states. The same held of `BitcastIntFromFloat32`
/// against `BitcastIntFromFloat64`.
///
/// # What answers and what does not
///
/// Seventy-one rows read a floating register, thirty-five at single precision
/// and thirty-six at double. A row that names the floating file only in the
/// slot it answers reads none, which is a constant, a load, a bitcast or a
/// conversion *into* the file, and both extracts, whose operand is a vector
/// and whose lane geometry is [`crate::packed`]'s.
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
/// The fourteen rows left are the table, because nothing else in the registry
/// names their operand at all. Eight are the comparisons and two are the
/// bitcasts out of the file: all ten write the integer file, so [`precision`]
/// is silent for them, and [`width`] is silent too because what they read is
/// no whole number. Two are `F32FromF64` and `F64FromF32`, which exist to
/// change precision and so read the file at the width that is not the one
/// they answer — the one pair for which reading [`precision`] would be
/// exactly wrong.
///
/// The last two are `VSplatF32` and `VSplatF64`, and they are the pair the
/// census below found rather than this seat: they write the vector file, so
/// [`precision`] is silent, and unlike every insert they declare no lane at
/// all, so [`crate::packed`] is silent too. A splat reads one scalar and
/// repeats it, so what it reads is a precision and not a lane, and it is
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

/// Answers whether one row reads a floating register through a slot it does
/// not answer in.
///
/// The first slot is what a row answers and the slots after it are what it
/// reads, which is [`crate::bank::Banks`]'s own indexing, so the question is
/// asked by splitting the declaration rather than by comparing an index
/// against a number written here. The one shape where the first slot is read
/// and not written is an access, and [`operand_precision`] answers that from
/// [`crate::access::Access`] before it reaches this.
fn reads_the_floating_bank(opcode: Opcode) -> bool {
    let named = crate::bank::banks(opcode);
    let Some((_answered, read)) = named.slots().split_first() else {
        return false;
    };
    read.iter()
        .flatten()
        .any(|bank| matches!(bank, crate::bank::Bank::Float))
}

/// Answers which width covers one count of bytes, absent where none does.
///
/// The comparison is against [`Width::bits`] and not against a pair of byte
/// counts written here, so the two widths keep one spelling of how large each
/// is. A count neither width covers answers absent rather than the nearer of
/// the two: a floating access two bytes wide is a row this format does not
/// carry, and answering [`Width::Low`] for one would be inventing a precision
/// for it.
fn at_bytes(bytes: u8) -> Option<Width> {
    let named = u32::from(bytes) * u8::BITS;
    [Width::Low, Width::Whole]
        .into_iter()
        .find(|width| width.bits() == named)
}

/// Answers the register width one access span lands in, absent where no
/// register is that wide.
///
/// A closed walk over [`crate::access::Span`], which is the closed name the
/// access column carries. The overflow the byte-count form has to guard
/// against cannot arise here: a span names seven values and the widest is
/// sixty-four bytes.
///
/// This answers the narrower question of the two: a span that *is* a register
/// width. `One` and `Two` fit inside a register and are neither of the two
/// widths this format names, so they answer absent here and `true` to
/// [`fits_register`]. A caller asking "may a scalar carry this" wants that
/// one; a caller asking "which width does this land at" wants this.
#[must_use]
pub fn register_width(span: crate::access::Span) -> Option<Width> {
    [Width::Low, Width::Whole]
        .into_iter()
        .find(|width| width.bits() == span.bits())
}

/// Answers whether one access span is one a scalar register can carry.
///
/// **This is the narrowing a scalar call wants.** A span names seven widths
/// and four of them fit a register, so a call written for scalar accesses is
/// partial on the span alone and has to say so — which is why one machine
/// turned three total calls into `Result` to refuse the three it can never be
/// handed.
///
/// It was asked whether [`crate::access::Span`] should split in two so such a
/// call would be total on its own type. The registry refuses that, and the
/// refusal is a count: fifty scalar rows and six vector rows carry `Eight`
/// between them, so the two sets overlap and a split would give one width two
/// spellings. This is the same narrowing without the second name.
///
/// Derived from [`Width::Whole`] and not from a byte count written here,
/// because how wide a whole register is has one statement in this format and
/// a second one here would be the table beside a table this crate exists to
/// remove.
#[must_use]
pub fn fits_register(span: crate::access::Span) -> bool {
    span.bits() <= Width::Whole.bits()
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::{
        EXTENSION_ROWS, Extension, Width, condition, extension,
        operand_precision, precision, seated, seating_row, width, zero_filled,
    };
    use crate::{
        access::Direction,
        bank::{Bank, banks},
        executable::Opcode,
    };

    /// The positive canary: the widths narrower than a register build an
    /// extension, and the one it builds is the one the registry hands back
    /// for a row that states it.
    ///
    /// The denominator is the extension registry itself, walked rather than
    /// listed, so the constructor is held against every row that states a
    /// seating and not against a list written beside it.
    #[test]
    fn the_constructor_answers_what_the_registry_answers() {
        let mut held = 0_usize;
        for opcode in every_opcode() {
            let Some(carried) = extension(opcode) else {
                continue;
            };
            assert_eq!(
                Extension::narrower(carried.bits(), carried.is_signed()),
                Some(carried),
                "{opcode:?} is not what its own width and sign build",
            );
            held += 1;
        }
        assert_eq!(held, EXTENSION_ROWS.len(), "the walk missed a row");
    }

    /// The negative canary: the register's own width and everything above it
    /// build nothing.
    ///
    /// An extension is what a row leaves above the bits it read, and a value
    /// filling the register leaves nothing above itself. A constructor that
    /// answered a whole-width extension would let a caller mask sixty-four
    /// bits to sixty-four and call it a narrowing.
    #[test]
    fn no_width_at_or_above_the_register_builds_an_extension() {
        for bits in [Width::Whole.bits(), 65, 128, u32::MAX] {
            assert_eq!(
                Extension::narrower(bits, false),
                None,
                "{bits} built an unsigned extension no register has room above",
            );
            assert_eq!(
                Extension::narrower(bits, true),
                None,
                "{bits} built a signed extension no register has room above",
            );
        }
    }

    /// Answers every row of the registry, by walking its whole tag space.
    ///
    /// A list written here would be a second statement of the registry and
    /// would go incomplete the moment a row is added. Walking the tags means
    /// a row this module never heard of still reaches every assertion below.
    fn every_opcode() -> impl Iterator<Item = Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag)
    }

    /// The two halves are the same size, one row each.
    ///
    /// This is the completeness guard, and it reads no name. An operation
    /// added at one width and forgotten at the other makes the two counts
    /// differ, and the counts are what fails. A pair of lists written out
    /// here instead would go incomplete with nothing saying so, which is the
    /// exact failure this crate exists to remove.
    #[test]
    fn every_operation_that_answers_answers_at_both_widths() {
        let low = every_opcode()
            .filter(|opcode| width(*opcode) == Some(Width::Low))
            .count();
        let whole = every_opcode()
            .filter(|opcode| width(*opcode) == Some(Width::Whole))
            .count();
        assert_eq!(
            low, whole,
            "one operation answers at one width and not the other"
        );
        assert_eq!(low, 88, "the low half holds eighty-eight rows");
    }

    /// What the zero-fill answer promises is what the format's own value
    /// calls perform.
    ///
    /// The assertion is a value and not a list. Every row the answer is
    /// `true` for is asked to leave a probe whose every bit is set with
    /// nothing above bit thirty-one, through whichever of the format's two
    /// value calls states its fill, and a row that answered `true` without
    /// performing it fails here rather than in the lowering that trusted it.
    #[test]
    fn every_row_that_promises_a_zero_fill_performs_one() {
        let probe = u64::MAX;
        let promised: Vec<Opcode> = every_opcode()
            .filter(|opcode| zero_filled(*opcode))
            .collect();
        let arithmetic = promised
            .iter()
            .filter(|opcode| width(**opcode).is_some())
            .count();
        let widening = promised
            .iter()
            .filter(|opcode| extension(**opcode).is_some())
            .count();
        assert_eq!(
            arithmetic, 89,
            "the low half of the scalar table is a different size here than \
             it is where it is counted",
        );
        assert_eq!(widening, 3, "the unsigned widenings are not three rows");
        assert_eq!(
            promised.len(),
            142,
            "the arithmetic, packet reads and unsigned memory loads promise zero fill",
        );
        for opcode in promised {
            if opcode == Opcode::PacketDataRange {
                assert_eq!(seated(opcode).unwrap().extended(probe), 0xff);
                continue;
            }
            if let Some(carried) = extension(opcode) {
                assert_eq!(
                    carried.extended(probe) >> Width::Low.bits(),
                    0,
                    "{opcode:?} promises a zero fill and extends above it"
                );
                continue;
            }
            if let Some(access) = opcode.access() {
                assert!(
                    access.width.bits() < Width::Whole.bits(),
                    "{opcode:?} promises a zero fill and defines the whole \
                     register"
                );
                continue;
            }
            if let Some(crate::packet::Effects {
                action: crate::packet::Action::Read(read),
                ..
            }) = crate::packet::effects(opcode)
            {
                assert!(matches!(
                    read.width,
                    crate::packet::ReadWidth::Octet
                        | crate::packet::ReadWidth::BigEndian16
                        | crate::packet::ReadWidth::BigEndian32
                ));
                continue;
            }
            let carried = width(opcode)
                .expect("a scalar row promises a zero fill at its own width");
            assert!(carried.is_narrowed(), "{opcode:?} states a whole width");
            assert_eq!(
                carried.answered(probe) >> carried.bits(),
                0,
                "a narrow answer reaches above its declared width"
            );
        }
    }

    /// The two rows that shipped the fault seat one width two ways, and the
    /// two register images are on the line.
    ///
    /// **The positive canary.** This is the exact pair a guest image ran:
    /// `Xconst8` places an eight-bit constant and `XLoad8U32O32` reads an
    /// eight-bit value, both into a whole register, and the numbers the two
    /// leave behind for the same eight bits differ. The comparison that read
    /// them is a [`Width::Low`] one, so what actually parted is the low word,
    /// and that is what is asserted rather than the whole register: a judge
    /// asserting only the top half would pass a format that agreed there and
    /// disagreed at bit thirty-one.
    ///
    /// A filter that cannot fail on this is not a filter, so the disagreement
    /// is held as a value at three levels: the seatings, the rows they name,
    /// and the two numbers a comparison saw.
    #[test]
    fn the_narrow_constant_and_the_narrow_value_seat_one_width_two_ways() {
        let byte = 0xff;
        let placed = seated(Opcode::Xconst8)
            .expect("a narrow constant seats what it places");
        let loaded = seated(Opcode::XLoad8U32O32)
            .expect("a narrow load seats what it read");
        assert_eq!(placed.bits(), loaded.bits(), "two widths, not two seats");
        assert_ne!(
            placed, loaded,
            "the constant and the value seat one width the same way"
        );
        assert_eq!(
            seating_row(Opcode::Xconst8),
            Some(Opcode::Sext8),
            "the narrow constant is not seated by the signed widening"
        );
        assert_eq!(
            seating_row(Opcode::XLoad8U32O32),
            Some(Opcode::Zext8),
            "the narrow load is not seated by the unsigned widening"
        );
        assert_eq!(
            Width::Low.narrowed(placed.extended(byte)),
            0xffff_ffff,
            "the placed byte does not reach the top of the low word"
        );
        assert_eq!(
            Width::Low.narrowed(loaded.extended(byte)),
            byte,
            "the loaded byte reaches above its own eight bits"
        );
        assert_ne!(
            Width::Low.narrowed(placed.extended(byte)),
            Width::Low.narrowed(loaded.extended(byte)),
            "a low comparison of the two sees one number"
        );
    }

    /// A constant seated the way a value is seated compares equal to it, and
    /// the registry holds a row for both fills at both narrow widths.
    ///
    /// **The first negative canary.** An answer that parted every pair would
    /// pass the test above and be worthless, so the agreeing pairs are held
    /// here by the same call: the signed widening seats what the signed
    /// constant places, the unsigned widening seats what the unsigned load
    /// reads, and each pair leaves one number for one operand.
    ///
    /// The eight-bit and sixteen-bit families are both walked because the lane
    /// that shipped the fault patched both and a judge that read one would
    /// have passed the other.
    #[test]
    fn a_value_seated_to_match_a_constant_is_the_same_register() {
        let probe = 0xf0f0;
        for (placed, matching) in [
            (Opcode::Xconst8, Opcode::Sext8),
            (Opcode::Xconst16, Opcode::Sext16),
            (Opcode::Xconst32, Opcode::Sext32),
            (Opcode::XLoad8U32O32, Opcode::Zext8),
            (Opcode::XLoad16LeU32O32, Opcode::Zext16),
            (Opcode::XLoad8S32O32, Opcode::Sext8),
            (Opcode::XLoad16LeS32O32, Opcode::Sext16),
        ] {
            assert_eq!(
                seating_row(placed),
                Some(matching),
                "{placed:?} is seated by some other row"
            );
            let left =
                seated(placed).expect("the walk kept only rows that seat");
            let right = extension(matching)
                .expect("a widening states how much it reads");
            assert_eq!(
                left, right,
                "{placed:?} and {matching:?} seat one width two ways"
            );
            assert_eq!(
                left.extended(probe),
                right.extended(probe),
                "{placed:?} and {matching:?} leave two registers"
            );
        }
    }

    /// A row that defines its whole register seats nothing, and a row that
    /// writes no integer register seats nothing.
    ///
    /// **The second negative canary, against a plausible answer.** An answer
    /// that said "sixty-four bits, zero filled" for every row it did not
    /// recognise would satisfy every equality above and would tell a lowering
    /// that `Xmov` promises an empty top half. Absence is the answer for a row
    /// that fills nothing, and it is held against the four families that could
    /// each have produced a plausible one: the whole half of the scalar table,
    /// the sixty-four-bit constant, the two opcode-carried constants, and the
    /// move.
    #[test]
    fn a_row_that_defines_its_whole_register_seats_nothing() {
        for opcode in [
            Opcode::Xconst64,
            Opcode::Xzero,
            Opcode::Xone,
            Opcode::Xmov,
            Opcode::Xadd64,
            Opcode::Nop,
            Opcode::Ret,
            Opcode::FConst64,
            Opcode::Vconst128,
        ] {
            assert_eq!(
                seated(opcode),
                None,
                "{opcode:?} claims a fill above bits it defines"
            );
        }
        let whole = every_opcode()
            .filter(|opcode| {
                width(*opcode) == Some(Width::Whole)
                    && seated(*opcode).is_some()
            })
            .count();
        assert_eq!(whole, 0, "a whole row seats a value narrower than itself");
    }

    /// Every seating any row of the registry states is one an extension row
    /// can write, and both fills occur at every width that seats.
    ///
    /// The completeness guard, and the guard against a plausible zero: a
    /// [`seating_row`] that answered nothing for everything would pass a test
    /// that only walked pairs, so the count of rows it answers for is on the
    /// line beside the count of rows that seat at all, and the two are equal.
    #[test]
    fn every_seating_the_registry_states_has_a_row_that_writes_it() {
        let seating: Vec<Opcode> = every_opcode()
            .filter(|opcode| seated(*opcode).is_some())
            .collect();
        let written = seating
            .iter()
            .filter(|opcode| seating_row(**opcode).is_some());
        assert_eq!(
            written.count(),
            seating.len(),
            "a row seats a value no extension of the registry can write"
        );
        let signed = seating
            .iter()
            .filter(|opcode| seated(**opcode).is_some_and(Extension::is_signed))
            .count();
        let unsigned = seating.len() - signed;
        assert_ne!(signed, 0, "no row of the registry seats with a sign");
        assert_ne!(unsigned, 0, "no row of the registry seats with zeroes");
        assert_eq!(
            (seating.len(), signed, unsigned),
            (174, 32, 142),
            "the seating census moved",
        );
        assert_eq!(
            unsigned,
            every_opcode().filter(|opcode| zero_filled(*opcode)).count(),
            "the zero-filled half of this census is a different size than the \
             call derived from it answers for",
        );
    }

    /// The narrow constants and the narrow reads part, and the parting is
    /// counted rather than named.
    ///
    /// The census the fault would have been caught by. Every pair of a narrow
    /// integer constant and a narrow integer read of the same bit count is
    /// walked, and both halves are held: the pairs that seat alike and the
    /// pairs that do not. A zero in either column means the walk found nothing
    /// and the numbers below are what says so.
    ///
    /// Every constant of this registry seats with a sign, because every
    /// integer constant reads its field as
    /// [`crate::immediate::Immediate::Signed`], so a lowering that wants a
    /// zero-filled narrow constant has no row to place it with and must place
    /// the widened value in a wider constant instead. That is the format's
    /// answer and it is stated here as a count and not as a sentence.
    #[test]
    fn every_narrow_constant_parts_from_the_unsigned_reads_of_its_width() {
        let constants: Vec<Opcode> = every_opcode()
            .filter(|opcode| {
                seated(*opcode).is_some()
                    && crate::place::placement(*opcode)
                        == Some(crate::place::Placement::Immediate)
            })
            .collect();
        let reads: Vec<Opcode> = every_opcode()
            .filter(|opcode| {
                seated(*opcode).is_some() && opcode.access().is_some()
            })
            .collect();
        let pairs = constants.iter().flat_map(|constant| {
            reads.iter().filter_map(move |read| {
                let placed = seated(*constant)?;
                let loaded = seated(*read)?;
                (placed.bits() == loaded.bits()).then_some(placed == loaded)
            })
        });
        let alike = pairs.clone().filter(|agreed| *agreed).count();
        let parted = pairs.filter(|agreed| !*agreed).count();
        assert_ne!(alike, 0, "no narrow constant agrees with any narrow read");
        assert_ne!(parted, 0, "no narrow constant parts from any narrow read");
        assert_eq!(
            (constants.len(), reads.len(), alike, parted),
            (3, 57, 26, 31),
            "the constant-against-read census moved",
        );
        assert!(
            constants
                .iter()
                .all(|opcode| seated(*opcode).is_some_and(Extension::is_signed)),
            "an integer constant of the registry seats with zeroes"
        );
    }

    /// The six rows the seating search walks are the six rows [`extension`]
    /// answers for.
    ///
    /// The list is a shortcut and never a statement, so it is held equal to a
    /// walk of the whole tag space. A widening added to the registry that this
    /// list does not carry fails here rather than making [`seating_row`]
    /// answer nothing for a row it should have named.
    #[test]
    fn the_seating_rows_are_every_row_that_states_an_extension() {
        let walked: Vec<Opcode> = every_opcode()
            .filter(|opcode| extension(*opcode).is_some())
            .collect();
        let mut listed = EXTENSION_ROWS;
        listed.sort_unstable();
        assert_eq!(
            walked.as_slice(),
            listed.as_slice(),
            "the seating search walks a different set from the one that states \
             an extension",
        );
    }

    /// A narrowing laid over a row that already promised one changes no bit.
    ///
    /// This is the whole of what the answer is for, held as an equality
    /// rather than as a claim: the value a promising row leaves behind and
    /// the value `Zext32` would leave behind after it are the same value, so
    /// the second row is one a lowering may decline to write. The probe has
    /// every bit set, so a fill that reached above bit thirty-one would part
    /// the two sides here.
    #[test]
    fn a_narrowing_after_a_promised_zero_fill_is_the_value_it_read() {
        let narrowing = extension(Opcode::Zext32)
            .expect("the thirty-two bit widening states what it reads");
        let promising: Vec<Opcode> = every_opcode()
            .filter(|opcode| zero_filled(*opcode) && width(*opcode).is_some())
            .collect();
        assert!(
            !promising.is_empty(),
            "no arithmetic row of the registry states a zero fill"
        );
        for opcode in promising {
            let carried =
                width(opcode).expect("the walk kept only rows that answer");
            let left = carried.answered(u64::MAX);
            assert_eq!(
                narrowing.extended(left),
                left,
                "a narrowing after {opcode:?} changes the register"
            );
        }
    }

    /// The sign is what parts the two halves of the extension family, and a
    /// signed one promises nothing.
    ///
    /// The negative canary beside the two above: were the answer to read the
    /// six extensions by width alone, `Sext32` would promise a fill it does
    /// not perform, and a lowering that dropped a narrowing after one would
    /// carry a sign into the half above bit thirty-one. Both halves are held
    /// here, and the value that separates them is on the line.
    #[test]
    fn a_signed_widening_promises_no_zero_fill_and_leaves_none() {
        for opcode in [Opcode::Zext8, Opcode::Zext16, Opcode::Zext32] {
            assert!(zero_filled(opcode), "{opcode:?} fills with its sign");
        }
        for opcode in [Opcode::Sext8, Opcode::Sext16, Opcode::Sext32] {
            assert!(!zero_filled(opcode), "{opcode:?} fills with zeroes");
            let carried =
                extension(opcode).expect("a widening states how much it reads");
            assert_ne!(
                carried.extended(u64::MAX) >> Width::Low.bits(),
                0,
                "{opcode:?} carries no sign above bit thirty-one"
            );
        }
    }

    /// A whole row states nothing about the half above bit thirty-one.
    ///
    /// The other negative canary. Every row of the whole half of the scalar
    /// table writes bits up there that are its answer, so a lowering reading
    /// this must not be told the register is narrow after one, and the count
    /// of such rows is the one [`width`] already answers for rather than a
    /// list written again.
    #[test]
    fn no_whole_row_promises_a_zero_fill() {
        let promising = every_opcode()
            .filter(|opcode| {
                width(*opcode) == Some(Width::Whole) && zero_filled(*opcode)
            })
            .count();
        assert_eq!(
            promising, 0,
            "a whole row promises the half above bit thirty-one is empty"
        );
    }

    /// A row that names no arithmetic operand says so, rather than saying
    /// sixty-four.
    ///
    /// `Nop` and `Ret` read nothing. `Xmov` moves a whole register and states
    /// no arithmetic width. `Zext32` states the width of what it *writes*,
    /// which is a different question and the one that made three lowerings
    /// treat it as a thirty-two-bit operation.
    ///
    /// `Bswap32` and `Bswap64` used to stand in this list beside the
    /// extensions and do not belong there. A byte swap converts nothing: it
    /// reads a stated number of bytes, reverses them, and writes as many as
    /// it read — which is [`width`]'s question exactly, and the same answer
    /// on both sides. They answer now.
    #[test]
    fn a_row_that_reads_no_arithmetic_operand_answers_nothing() {
        for opcode in [
            Opcode::Nop,
            Opcode::Ret,
            Opcode::Xmov,
            Opcode::Zext32,
            Opcode::Sext32,
            Opcode::Xconst64,
            Opcode::Jump,
        ] {
            assert_eq!(
                width(opcode),
                None,
                "{opcode:?} states an operand width it does not have"
            );
        }
    }

    /// Every extension is spelled at both signs, and at three bit counts.
    ///
    /// The completeness guard of [`extension`], and it reads no name. A row
    /// stated at one sign and forgotten at the other makes the two counts
    /// differ, and the counts are what fails — the same sentence
    /// [`every_operation_that_answers_answers_at_both_widths`] holds the
    /// arithmetic table to.
    #[test]
    fn every_extension_answers_at_both_signs() {
        let signed: Vec<u32> = every_opcode()
            .filter_map(extension)
            .filter(|reads| reads.is_signed())
            .map(Extension::bits)
            .collect();
        let unsigned: Vec<u32> = every_opcode()
            .filter_map(extension)
            .filter(|reads| !reads.is_signed())
            .map(Extension::bits)
            .collect();
        assert_eq!(
            signed, unsigned,
            "one width is extended at one sign and not at the other"
        );
        assert_eq!(
            signed,
            [u8::BITS, u16::BITS, u32::BITS],
            "the widths extended are not the three the registry spells"
        );
    }

    /// A row that extends states no arithmetic width, and the reverse.
    ///
    /// The two tables are disjoint by construction and neither says so on its
    /// own. [`width`] refuses the six because the number in their name is the
    /// width of what they *write*; [`extension`] answers only those six,
    /// because what it states is how much of an operand survives and every
    /// other row either reads a whole operand or names no operand at all. A
    /// row that answered both would be saying its operand is read at two
    /// widths at once.
    #[test]
    fn no_row_both_extends_and_names_an_arithmetic_width() {
        for opcode in every_opcode() {
            assert!(
                extension(opcode).is_none() || width(opcode).is_none(),
                "{opcode:?} reads its operand at an arithmetic width and at \
                 an extension's width both"
            );
        }
    }

    /// What every extension row is named is what this table says it is.
    ///
    /// This is the one place in the tree that reads an extension's spelling,
    /// and it reads it to hold the table against it rather than to lower
    /// anything. Six machines used to read it instead, and none of them could
    /// be held to anything: a row renamed in the registry changed what all
    /// six emitted and no judge that reads the format could see it, because
    /// the format stated nothing to disagree with.
    ///
    /// Stated once here, in a test, the spelling has somewhere to disagree
    /// with. A row added to the registry that this table never heard of fails
    /// here, and a row whose name and whose stated bit count part company
    /// fails here, and in both cases the six machines are already reading the
    /// table and not the name.
    #[test]
    fn every_row_spelled_an_extension_is_stated_one() {
        for opcode in every_opcode() {
            let named = alloc::format!("{opcode:?}");
            let spelled = named
                .strip_prefix("Zext")
                .map(|digits| (digits, false))
                .or_else(|| {
                    named.strip_prefix("Sext").map(|digits| (digits, true))
                })
                .and_then(|(digits, signed)| {
                    digits.parse::<u32>().ok().map(|bits| (bits, signed))
                });
            assert_eq!(
                extension(opcode)
                    .map(|reads| (reads.bits(), reads.is_signed())),
                spelled,
                "{opcode:?} is spelled one extension and stated another"
            );
        }
    }

    /// An extension fills the register above what it read, by its sign.
    ///
    /// Asked at the operand whose top read bit is set, because that is the
    /// only operand a signed extension and an unsigned one differ over, and
    /// asked with rubbish above the bits read, because a machine that forgot
    /// to cut would carry it through. The bytes are asked beside the bits so
    /// the two spellings of one number cannot part company.
    #[test]
    fn an_extension_fills_the_register_by_its_sign() {
        for opcode in every_opcode() {
            let Some(reads) = extension(opcode) else {
                continue;
            };
            assert_eq!(
                u64::from(reads.bytes()).saturating_mul(u64::from(u8::BITS)),
                u64::from(reads.bits()),
                "{opcode:?} states a byte count that is not its bit count"
            );
            let top = 1u64 << (reads.bits() - 1);
            let probe = u64::MAX;
            assert_eq!(
                reads.narrowed(probe),
                reads.mask(),
                "{opcode:?} reads something other than the bits it states"
            );
            assert_eq!(
                reads.extended(probe),
                if reads.is_signed() {
                    u64::MAX
                } else {
                    reads.mask()
                },
                "{opcode:?} leaves the wrong fill above an operand whose \
                 every bit is set"
            );
            assert_eq!(
                reads.extended(top),
                if reads.is_signed() {
                    u64::MAX ^ (top.wrapping_sub(1))
                } else {
                    top
                },
                "{opcode:?} leaves the wrong fill above an operand whose \
                 highest read bit alone is set"
            );
            assert_eq!(
                reads.extended(reads.mask().wrapping_add(1)),
                0,
                "{opcode:?} carries a bit it does not read"
            );
        }
    }

    /// A shift count past the width wraps rather than emptying the register.
    ///
    /// The count is asked at the boundary and one past it at both widths,
    /// because that is the only place a masking answer and a saturating one
    /// differ. A machine that shifted a low row by thirty-two would answer
    /// zero and PolyASM answers the operand back.
    #[test]
    fn a_shift_count_is_read_modulo_the_width() {
        assert_eq!(Width::Low.shift_count(0), 0);
        assert_eq!(Width::Low.shift_count(31), 31);
        assert_eq!(Width::Low.shift_count(32), 0);
        assert_eq!(Width::Low.shift_count(33), 1);
        assert_eq!(Width::Low.shift_count(63), 31);
        assert_eq!(Width::Whole.shift_count(0), 0);
        assert_eq!(Width::Whole.shift_count(32), 32);
        assert_eq!(Width::Whole.shift_count(63), 63);
        assert_eq!(Width::Whole.shift_count(64), 0);
        assert_eq!(Width::Whole.shift_count(65), 1);
        assert_eq!(Width::Low.shift_count(0xffff_ffff_ffff_ff21), 1);
        assert_eq!(Width::Whole.shift_count(0xffff_ffff_ffff_ff21), 33);
        for count in 0..=u16::MAX {
            let count = u64::from(count);
            assert!(
                Width::Low.shift_count(count) < Width::Low.bits(),
                "a low shift of {count} reaches past the width it reads at"
            );
            assert!(
                Width::Whole.shift_count(count) < Width::Whole.bits(),
                "a whole shift of {count} reaches past the width it reads at"
            );
        }
    }

    /// A low row's sign is bit thirty-one and a whole row's is bit
    /// sixty-three.
    ///
    /// The operand that separates them is one negative at thirty-two bits and
    /// positive at sixty-four, which is every operand whose low word has its
    /// top bit set and whose high word does not.
    #[test]
    fn a_width_reads_its_own_top_bit_as_the_sign() {
        assert_eq!(Width::Low.signed(0x0000_0000_8000_0000), -2_147_483_648);
        assert_eq!(Width::Whole.signed(0x0000_0000_8000_0000), 2_147_483_648);
        assert_eq!(Width::Low.signed(u64::MAX), -1);
        assert_eq!(Width::Whole.signed(u64::MAX), -1);
        assert_eq!(Width::Low.signed(0xffff_ffff_0000_0007), 7);
        assert_eq!(Width::Whole.signed(0xffff_ffff_0000_0007), -4_294_967_289);
    }

    /// A divisor is zero at the width the row reads it at, and not before.
    ///
    /// The pair that matters is `0x1_0000_0000`: a whole row divides by it
    /// and a low row is dividing by zero. A judge that asks one question for
    /// both widths holds itself back from every divisor whose low word is
    /// zero, including ones a whole row answers for.
    #[test]
    fn a_divisor_is_absent_exactly_where_the_width_reads_zero() {
        assert_eq!(Width::Low.divisor(0), None);
        assert_eq!(Width::Whole.divisor(0), None);
        assert_eq!(Width::Low.divisor(0x1_0000_0000), None);
        assert_eq!(Width::Whole.divisor(0x1_0000_0000), Some(0x1_0000_0000));
        assert_eq!(Width::Low.divisor(0xffff_ffff_0000_0003), Some(3));
        assert_eq!(
            Width::Whole.divisor(0xffff_ffff_0000_0003),
            Some(0xffff_ffff_0000_0003)
        );
    }

    /// A whole row reads every bit and a low row reads the low word.
    #[test]
    fn a_width_cuts_a_value_to_the_bits_it_reads() {
        assert_eq!(Width::Whole.narrowed(u64::MAX), u64::MAX);
        assert_eq!(Width::Low.narrowed(u64::MAX), 0xffff_ffff);
        assert_eq!(Width::Low.narrowed(0xdead_beef_cafe_f00d), 0xcafe_f00d);
        assert_eq!(
            Width::Whole.narrowed(0xdead_beef_cafe_f00d),
            0xdead_beef_cafe_f00d
        );
    }

    /// The two widths are not the same answer.
    ///
    /// Held over the whole tag space rather than over a pair, so a change
    /// that collapsed the two variants into one answer fails here however it
    /// is spelled.
    #[test]
    fn the_narrow_half_is_the_only_one_that_is_narrowed() {
        assert!(Width::Low.is_narrowed());
        assert!(!Width::Whole.is_narrowed());
        assert_eq!(Width::Low.bits(), 32);
        assert_eq!(Width::Whole.bits(), 64);
        assert!(
            every_opcode().any(|opcode| width(opcode) == Some(Width::Low)),
            "no row reads its operands at thirty-two bits, which is an empty \
             answer and not an agreement"
        );
    }

    /// A row that tests a condition answers where it carries a width, and
    /// answers the whole register where it carries none.
    ///
    /// The two families are asserted apart rather than against one list,
    /// because collapsing them is exactly the mistake five machines made in
    /// three different directions. `XSelect32` is the only row here that
    /// reads anything less than a register, and a change that made
    /// `FSelect32` join it — or that made `XSelect32` leave — fails on one of
    /// these two lines.
    #[test]
    fn a_condition_is_read_at_the_width_its_row_carries() {
        assert_eq!(condition(Opcode::XSelect32), Some(Width::Low));
        for opcode in [
            Opcode::XSelect64,
            Opcode::FSelect32,
            Opcode::FSelect64,
            Opcode::BrIf,
            Opcode::BrIfNot,
        ] {
            assert_eq!(
                condition(opcode),
                Some(Width::Whole),
                "{opcode:?} carries no width of its own and reads its \
                 condition at something other than the whole register"
            );
        }
    }

    /// A row that tests nothing says so.
    ///
    /// Held over the whole tag space and not over a list, so a row that grew
    /// a condition answer without meaning to fails here. The count is the
    /// band: seven rows test a condition and every other row of the registry
    /// answers nothing, so a lowering that reached here for a row that
    /// branches on a comparison gets absence and cannot mistake it for
    /// sixty-four.
    #[test]
    fn exactly_the_rows_that_test_a_condition_answer() {
        let testing = every_opcode()
            .filter(|opcode| condition(*opcode).is_some())
            .count();
        assert_eq!(
            testing, 6,
            "the registry holds a number of condition-testing rows this \
             module does not expect"
        );
        for opcode in [
            Opcode::Xadd64,
            Opcode::Xeq32,
            Opcode::BrIfXeq32,
            Opcode::Fmov,
            Opcode::Jump,
            Opcode::Nop,
        ] {
            assert_eq!(
                condition(opcode),
                None,
                "{opcode:?} tests no condition and states a width for one"
            );
        }
    }

    /// A condition's width and the answer read at it are one statement.
    ///
    /// The operand that separates the two readings is the one every machine
    /// parted on: empty in its low word and set above it. `XSelect32` reads
    /// it false and everything else here reads it true, and a machine that
    /// narrowed a float select's condition answered false for all of them.
    #[test]
    fn the_condition_that_parted_the_machines_reads_one_way_per_row() {
        let apart = 0xffff_ffff_0000_0000_u64;
        let Some(narrow) = condition(Opcode::XSelect32) else {
            panic!("`XSelect32` states no condition width")
        };
        assert!(!narrow.truth(apart));
        for opcode in [
            Opcode::XSelect64,
            Opcode::FSelect32,
            Opcode::FSelect64,
            Opcode::BrIf,
        ] {
            let Some(at) = condition(opcode) else {
                panic!("{opcode:?} states no condition width")
            };
            assert!(
                at.truth(apart),
                "{opcode:?} reads a condition set above its low word as false"
            );
            assert!(!at.truth(0), "{opcode:?} reads an empty condition as true")
        }
    }

    /// A narrow answer fills the register above it with zeroes.
    ///
    /// Every number here is written out rather than computed from
    /// [`Width::narrowed`], because the two calls agree on every value and a
    /// judge that reached for one to check the other would be asserting that
    /// a function equals itself. The value at the bottom is the one the
    /// floating select parted on: `polytime-machine-host` answered
    /// `0xaaaa_bbbb_cccc_dddd` for a `FSelect32` that took that arm and
    /// `polytime-backend-interpret` answered `0x0000_0000_cccc_dddd`, and
    /// the second of the two is what is written here.
    #[test]
    fn a_narrow_answer_fills_the_register_above_it_with_zeroes() {
        assert_eq!(Width::Low.answered(0xdead_beef_cafe_f00d), 0xcafe_f00d);
        assert_eq!(
            Width::Whole.answered(0xdead_beef_cafe_f00d),
            0xdead_beef_cafe_f00d
        );
        assert_eq!(Width::Low.answered(u64::MAX), 0xffff_ffff);
        assert_eq!(Width::Whole.answered(u64::MAX), u64::MAX);
        assert_eq!(Width::Low.answered(0), 0);
        assert_eq!(Width::Low.answered(0xaaaa_bbbb_cccc_dddd), 0xcccc_dddd);
        assert_eq!(
            Width::Whole.answered(0xaaaa_bbbb_cccc_dddd),
            0xaaaa_bbbb_cccc_dddd
        );
        assert_eq!(
            Width::Low.answered(0xffff_ffff_0000_0000),
            0,
            "a narrow answer whose low word is empty is empty, and a \
             register left carrying what the source held above it is not"
        );
    }

    /// Every row that writes the floating bank states how wide its answer is.
    ///
    /// Held over the whole tag space against [`banks`], so a floating row
    /// added to the registry without a precision fails here rather than in
    /// the machine that filled the half above its answer with whatever the
    /// slot held. The predicate is the registry's own declaration and not a
    /// name: a row writes the floating bank when its first slot names that
    /// file and the row is not a store, which is the one shape where the
    /// first slot is the value read out rather than the answer written.
    #[test]
    fn every_row_that_writes_the_floating_bank_states_its_precision() {
        let mut silent = alloc::vec::Vec::new();
        let mut spoken = alloc::vec::Vec::new();
        let mut single = 0_usize;
        let mut double = 0_usize;
        for opcode in every_opcode() {
            let writes_float = matches!(
                banks(opcode).slots().first().copied().flatten(),
                Some(Bank::Float)
            ) && !matches!(
                opcode.access().map(|access| access.direction),
                Some(Direction::Write | Direction::ReadModifyWrite)
            );
            match (writes_float, precision(opcode)) {
                (true, None) => silent.push(opcode),
                (false, Some(_)) => spoken.push(opcode),
                (true, Some(Width::Sixteen)) => {
                    panic!(
                        "{opcode:?} declares an unsupported floating precision"
                    )
                }
                (true, Some(Width::Low)) => single += 1,
                (true, Some(Width::Whole)) => double += 1,
                (false, None) => {}
            }
        }
        assert!(
            silent.is_empty(),
            "these rows write the floating bank and state no precision: \
             {silent:?}"
        );
        assert!(
            spoken.is_empty(),
            "these rows write no floating register and state a precision: \
             {spoken:?}"
        );
        assert_eq!(single, 27, "the single-precision half holds twenty-seven");
        assert_eq!(double, 28, "the double-precision half holds twenty-eight");
    }

    /// The floating bank's two halves are one row apart, and `Fmov` is it.
    ///
    /// Every floating operation the registry carries is spelled at both
    /// precisions, so the counts would match exactly but for the move, which
    /// carries a slot's bits rather than computing a value and therefore has
    /// no narrow twin to pair against. Asserting the difference is one row
    /// and naming which row it is turns the asymmetry above from a number
    /// somebody measured into a statement about the set.
    #[test]
    fn the_only_floating_row_without_a_narrow_twin_is_the_move() {
        assert_eq!(precision(Opcode::Fmov), Some(Width::Whole));
        assert_eq!(precision(Opcode::FSelect32), Some(Width::Low));
        assert_eq!(precision(Opcode::FSelect64), Some(Width::Whole));
        assert_eq!(precision(Opcode::Fload32LeZ), Some(Width::Low));
        assert_eq!(precision(Opcode::Fload64LeZ), Some(Width::Whole));
        assert_eq!(precision(Opcode::F32FromX64U), Some(Width::Low));
        assert_eq!(precision(Opcode::F64FromX32S), Some(Width::Whole));
        for opcode in [
            Opcode::Fstore32LeZ,
            Opcode::Fstore64LeZ,
            Opcode::XSelect32,
            Opcode::Feq32,
            Opcode::X32FromF64S,
            Opcode::Vmov,
            Opcode::Nop,
        ] {
            assert_eq!(
                precision(opcode),
                None,
                "{opcode:?} writes no floating register and states a \
                 precision for one"
            );
        }
    }

    /// A floating select's answer is the arm it took, cut to its precision.
    ///
    /// The two calls this seat added are one statement when they are read
    /// together, and this is the reading: the precision says how wide, and
    /// the fill says what is left above. Both numbers are written out, and
    /// the pair of them is exactly what the five machines answered five
    /// different ways.
    #[test]
    fn a_narrow_floating_answer_is_cut_and_filled_by_one_sentence() {
        let Some(narrow) = precision(Opcode::FSelect32) else {
            panic!("`FSelect32` states no precision")
        };
        let Some(wide) = precision(Opcode::FSelect64) else {
            panic!("`FSelect64` states no precision")
        };
        assert_eq!(narrow.answered(0xaaaa_bbbb_cccc_dddd), 0xcccc_dddd);
        assert_eq!(wide.answered(0xaaaa_bbbb_cccc_dddd), 0xaaaa_bbbb_cccc_dddd);
        let Some(at) = width(Opcode::XSelect32) else {
            panic!("`XSelect32` states no width")
        };
        assert_eq!(
            at.answered(0xaaaa_bbbb_cccc_dddd),
            narrow.answered(0xaaaa_bbbb_cccc_dddd),
            "the integer bank and the floating one fill the half above a \
             narrow answer differently, which is two rules where the format \
             states one"
        );
    }

    /// Every one of the fifty-five rows is asked what its answer is, and not
    /// the two the select is.
    ///
    /// [`a_narrow_floating_answer_is_cut_and_filled_by_one_sentence`] asks
    /// `FSelect32` and `FSelect64`. Fifty-three rows write the floating bank
    /// without being asked anything at all there, and the census beside it
    /// asks only whether they *state* a precision — never what the width they
    /// state does to a register. A machine reads the pair, so the pair is what
    /// has to be held, and it is held here once per row.
    ///
    /// The probe carries a different pattern in each half and nothing but set
    /// bits above the narrow one, which is what makes the two readings
    /// distinguishable at all: a probe whose upper half is empty is answered
    /// identically by both widths, and a judge built on one says nothing. That
    /// the two answers differ is asserted, so a probe that stopped telling
    /// them apart fails here rather than passing every row.
    ///
    /// Both banks are held to one sentence, twenty-seven times rather than
    /// once: a narrow floating answer is the narrow integer answer, because
    /// the fill above a narrow answer is the format's and not the bank's.
    #[test]
    fn every_row_that_states_a_precision_answers_at_the_width_it_states() {
        let probe = 0xffff_ffff_cccc_dddd_u64;
        let Some(at) = width(Opcode::XSelect32) else {
            panic!("`XSelect32` states no width")
        };
        assert_ne!(
            Width::Low.answered(probe),
            Width::Whole.answered(probe),
            "the probe is answered the same at both widths, so no row below \
             is asked anything"
        );
        let mut narrow = 0_usize;
        let mut wide = 0_usize;
        for opcode in every_opcode() {
            let Some(named) = precision(opcode) else {
                continue;
            };
            assert!(
                matches!(
                    banks(opcode).slots().first().copied().flatten(),
                    Some(Bank::Float)
                ),
                "{opcode:?} states a precision for a slot that names no \
                 floating register"
            );
            match named {
                Width::Sixteen => {
                    panic!(
                        "{opcode:?} declares an unsupported floating precision"
                    )
                }
                Width::Low => {
                    narrow = narrow.saturating_add(1);
                    assert_eq!(
                        named.answered(probe),
                        at.answered(probe),
                        "{opcode:?} fills the half above its narrow answer \
                         differently from the integer bank"
                    );
                    assert_eq!(
                        named.answered(probe),
                        0xcccc_dddd,
                        "{opcode:?} answers something other than the low \
                         word of what it computed"
                    );
                }
                Width::Whole => {
                    wide = wide.saturating_add(1);
                    assert_eq!(
                        named.answered(probe),
                        probe,
                        "{opcode:?} loses a bit of an answer that occupies \
                         the whole register"
                    );
                }
            }
        }
        assert_eq!(
            (narrow, wide),
            (27, 28),
            "the fifty-five rows are not the twenty-seven and twenty-eight \
             the census names"
        );
    }

    /// The two halves pair off group by group, and the one row with no twin
    /// is the one this format declares a move.
    ///
    /// [`the_only_floating_row_without_a_narrow_twin_is_the_move`] names
    /// seven rows out of the fifty-five and the census beside it counts the
    /// halves, so a row whose precision is written at the wrong half leaves
    /// both green wherever some other row is written at the wrong half too:
    /// the totals stay twenty-seven and twenty-eight, and the two wrong rows
    /// answer for each other.
    ///
    /// So the pairing is held here instead. Each row is grouped by everything
    /// it declares *apart* from the width its precision states — the register
    /// file of every slot, how its immediate is read, the shape of its access,
    /// the source of its conversion and the shape of its lane — and the two
    /// halves of one group have to be the same size. A precision written at
    /// the wrong half moves one row from one side of its own group to the
    /// other, and that group's two counts are what fails.
    ///
    /// One group is one row heavier on the wide side. That row is read out of
    /// [`crate::place::moves`] and not out of the spelling `Fmov`: a move
    /// carries a slot's bits and computes no value, so it has no narrow
    /// spelling to pair against, and the declaration that it is a move is the
    /// registry's own.
    #[test]
    fn the_halves_pair_off_and_the_row_left_over_is_the_declared_move() {
        let mut groups: Vec<(Shape, usize, usize, usize)> = Vec::new();
        for opcode in every_opcode() {
            let Some(named) = precision(opcode) else {
                continue;
            };
            let held = self::shape(opcode);
            let position = match groups.iter().position(|group| group.0 == held)
            {
                Some(position) => position,
                None => {
                    groups.push((held, 0, 0, 0));
                    let Some(position) = groups.len().checked_sub(1) else {
                        panic!("a group just pushed is at no position")
                    };
                    position
                }
            };
            let Some(group) = groups.get_mut(position) else {
                panic!("a group just found is at no position")
            };
            match named {
                Width::Sixteen => {
                    panic!(
                        "{opcode:?} declares an unsupported floating precision"
                    )
                }
                Width::Low => group.1 = group.1.saturating_add(1),
                Width::Whole => group.2 = group.2.saturating_add(1),
            }
            if crate::place::moves(opcode) {
                group.3 = group.3.saturating_add(1);
                assert_eq!(
                    named,
                    Width::Whole,
                    "{opcode:?} is a move and states a narrow precision, so \
                     it carries a slot's bits and cuts them"
                );
            }
        }
        let uneven: Vec<&(Shape, usize, usize, usize)> =
            groups.iter().filter(|group| group.1 != group.2).collect();
        let [group] = uneven.as_slice() else {
            panic!(
                "the halves are uneven in {} groups and not in the one the \
                 move stands in",
                uneven.len()
            )
        };
        assert_eq!(
            group.2,
            group.1.saturating_add(1),
            "the group the move stands in is heavier by something other than \
             the move"
        );
        assert_eq!(
            group.3, 1,
            "the group whose halves are uneven holds no declared move, so \
             the row left over is an operation spelled at one precision only"
        );
        let moves: usize = groups
            .iter()
            .map(|group| group.3)
            .fold(0, usize::saturating_add);
        assert_eq!(
            moves, 1,
            "the floating bank carries a number of moves other than one, and \
             the pairing above names the wrong asymmetry"
        );
        let narrow: usize = groups
            .iter()
            .map(|group| group.1)
            .fold(0, usize::saturating_add);
        let wide: usize = groups
            .iter()
            .map(|group| group.2)
            .fold(0, usize::saturating_add);
        assert_eq!((narrow, wide), (27, 28));
    }

    /// Every row that reads the floating bank states how wide what it reads
    /// is.
    ///
    /// The mirror of
    /// [`every_row_that_writes_the_floating_bank_states_its_precision`], and
    /// it is held the same way: over the whole tag space, against the
    /// registry's own declaration rather than against a name. A row reads the
    /// floating file when a slot it does not answer in names that file, and
    /// also when its *first* slot does and the row stores, which is the one
    /// shape where that slot is a value read out. So a floating row added to
    /// the registry without an operand width fails here rather than in the
    /// machine that guessed one from its spelling.
    #[test]
    fn every_row_that_reads_the_floating_bank_states_what_it_reads() {
        let mut silent: Vec<Opcode> = Vec::new();
        let mut spoken: Vec<Opcode> = Vec::new();
        let mut single = 0_usize;
        let mut double = 0_usize;
        for opcode in every_opcode() {
            let named = banks(opcode);
            let Some((answered, rest)) = named.slots().split_first() else {
                panic!("{opcode:?} declares no slots at all")
            };
            let reads_out = matches!(
                opcode.access().map(|access| access.direction),
                Some(Direction::Write | Direction::ReadModifyWrite)
            );
            let reads_float = rest
                .iter()
                .flatten()
                .any(|bank| matches!(bank, Bank::Float))
                || (matches!(answered, Some(Bank::Float)) && reads_out);
            match (reads_float, operand_precision(opcode)) {
                (true, None) => silent.push(opcode),
                (false, Some(_)) => spoken.push(opcode),
                (true, Some(Width::Sixteen)) => {
                    panic!(
                        "{opcode:?} declares an unsupported floating precision"
                    )
                }
                (true, Some(Width::Low)) => single += 1,
                (true, Some(Width::Whole)) => double += 1,
                (false, None) => {}
            }
        }
        assert!(
            silent.is_empty(),
            "these rows read the floating bank and state no width for what \
             they read: {silent:?}"
        );
        assert!(
            spoken.is_empty(),
            "these rows read no floating register and state a width for one: \
             {spoken:?}"
        );
        assert_eq!(single, 34, "the single-precision half holds thirty-four");
        assert_eq!(double, 35, "the double-precision half holds thirty-five");
    }

    /// The rows that read the floating file at a width other than the one
    /// they answer are the two that exist to change precision.
    ///
    /// Every other row over that file reads it at the precision it writes,
    /// which is why [`operand_precision`] reads [`precision`] for thirty-one
    /// of them rather than listing them. The two exceptions are named here
    /// and their widths asserted the way round they are, so a table that
    /// spelled them the other way round — the one mistake a row whose whole
    /// purpose is to change precision invites — fails rather than passing as
    /// "a precision was stated".
    #[test]
    fn the_rows_that_read_one_precision_and_answer_another_are_the_two_that_change_it()
     {
        let mut changing: Vec<Opcode> = Vec::new();
        for opcode in every_opcode() {
            let (Some(read), Some(answered)) =
                (operand_precision(opcode), precision(opcode))
            else {
                continue;
            };
            if read != answered {
                changing.push(opcode);
            }
        }
        assert_eq!(
            changing,
            [Opcode::F32FromF64, Opcode::F64FromF32],
            "a row reads the floating file at a width other than the one it \
             answers and is not one of the two rows that exist to change \
             precision"
        );
        assert_eq!(
            operand_precision(Opcode::F32FromF64),
            Some(Width::Whole),
            "the row that answers a single reads a single, so it changes \
             nothing"
        );
        assert_eq!(
            operand_precision(Opcode::F64FromF32),
            Some(Width::Low),
            "the row that answers a double reads a double, so it changes \
             nothing"
        );
    }

    /// Which rows read a floating operand and which only answer one.
    ///
    /// The census above counts and this names, because a count is answered
    /// identically by a table that put two rows in each other's place. Every
    /// family [`operand_precision`] answers from is asked once here — a
    /// comparison, a bitcast out of the file, a conversion out of it, a
    /// store, an insert into a lane, a splat, an arithmetic row and the move
    /// — and so is every family that reads no float while naming the file in
    /// the slot it answers.
    #[test]
    fn the_families_that_read_a_float_are_named_and_so_are_the_ones_that_do_not()
     {
        for (opcode, read) in [
            (Opcode::Feq32, Width::Low),
            (Opcode::Flteq64, Width::Whole),
            (Opcode::BitcastIntFromFloat32, Width::Low),
            (Opcode::BitcastIntFromFloat64, Width::Whole),
            (Opcode::X64FromF32SSat, Width::Low),
            (Opcode::X32FromF64S, Width::Whole),
            (Opcode::Fstore32LeZ, Width::Low),
            (Opcode::Fstore64LeZ, Width::Whole),
            (Opcode::VInsertF32, Width::Low),
            (Opcode::VInsertF64, Width::Whole),
            (Opcode::Fadd32, Width::Low),
            (Opcode::FSelect64, Width::Whole),
            (Opcode::Fmov, Width::Whole),
        ] {
            assert_eq!(
                operand_precision(opcode),
                Some(read),
                "{opcode:?} reads a floating operand of another width than \
                 the one it is written for"
            );
        }
        for opcode in [
            Opcode::FConst32,
            Opcode::Fload32LeZ,
            Opcode::Fload64LeZ,
            Opcode::BitcastFloatFromInt32,
            Opcode::F32FromX64U,
            Opcode::FExtractV32x4,
            Opcode::FExtractV64x2,
            Opcode::VInsertX32,
            Opcode::XSelect32,
            Opcode::Xadd64,
            Opcode::Nop,
        ] {
            assert_eq!(
                operand_precision(opcode),
                None,
                "{opcode:?} reads no floating register and states a width \
                 for one"
            );
        }
    }

    /// The two halves of the operand side pair off group by group, and the
    /// row left over is the declared move.
    ///
    /// The same guard as
    /// [`the_halves_pair_off_and_the_row_left_over_is_the_declared_move`] and
    /// for the same reason: the census counts thirty-five and thirty-six, so
    /// two rows written at each other's half leave it green. Grouping by
    /// everything a row declares *apart* from the width it reads moves one of
    /// the two out of its own group's half, and the group's counts are what
    /// fails.
    ///
    /// A conversion out of the floating file carries its own declaration into
    /// the key, minus the source it states, so the sixteen of them stand in
    /// eight groups of two rather than in one heap with the bitcasts, where a
    /// row written at the wrong half could be answered for by another.
    ///
    /// One group is a row heavier on the wide side, and it is the move's:
    /// `Fmov` carries a slot's bits whole and has no narrow spelling to pair
    /// against, on the side it reads as much as on the side it answers.
    #[test]
    fn the_halves_of_the_operand_side_pair_off_and_the_move_is_left_over() {
        let mut groups: Vec<(Read, usize, usize, usize)> = Vec::new();
        for opcode in every_opcode() {
            let Some(named) = operand_precision(opcode) else {
                continue;
            };
            let held = self::read_shape(opcode);
            let position = match groups.iter().position(|group| group.0 == held)
            {
                Some(position) => position,
                None => {
                    groups.push((held, 0, 0, 0));
                    let Some(position) = groups.len().checked_sub(1) else {
                        panic!("a group just pushed is at no position")
                    };
                    position
                }
            };
            let Some(group) = groups.get_mut(position) else {
                panic!("a group just found is at no position")
            };
            match named {
                Width::Sixteen => {
                    panic!(
                        "{opcode:?} declares an unsupported floating precision"
                    )
                }
                Width::Low => group.1 = group.1.saturating_add(1),
                Width::Whole => group.2 = group.2.saturating_add(1),
            }
            if crate::place::moves(opcode) {
                group.3 = group.3.saturating_add(1);
                assert_eq!(
                    named,
                    Width::Whole,
                    "{opcode:?} is a move and reads a narrow operand, so it \
                     carries a slot's bits and cuts them"
                );
            }
        }
        let uneven: Vec<&(Read, usize, usize, usize)> =
            groups.iter().filter(|group| group.1 != group.2).collect();
        let [group] = uneven.as_slice() else {
            panic!(
                "the halves are uneven in {} groups and not in the one the \
                 move stands in",
                uneven.len()
            )
        };
        assert_eq!(
            group.2,
            group.1.saturating_add(1),
            "the group the move stands in is heavier by something other than \
             the move"
        );
        assert_eq!(
            group.3, 1,
            "the group whose halves are uneven holds no declared move, so \
             the row left over is an operation spelled at one precision only"
        );
        let narrow: usize = groups
            .iter()
            .map(|group| group.1)
            .fold(0, usize::saturating_add);
        let wide: usize = groups
            .iter()
            .map(|group| group.2)
            .fold(0, usize::saturating_add);
        assert_eq!((narrow, wide), (34, 35));
    }

    /// Everything one row declares apart from the width it reads.
    ///
    /// [`Shape`] with the conversion out of the floating file added, because
    /// that is the one declaration [`Shape`] drops for holding the answer
    /// side: it keeps a conversion's source and drops its destination, and
    /// here the source is the width being paired and the destination is what
    /// separates one conversion from another.
    type Read = (Shape, Option<(Width, bool, crate::convert::OutOfRange)>);

    /// Reads one row's shape for the operand side of the floating file.
    fn read_shape(opcode: Opcode) -> Read {
        (
            self::shape(opcode),
            match crate::convert::converted(opcode) {
                Some(crate::convert::Conversion::ToInteger {
                    destination,
                    signed,
                    out_of_range,
                    ..
                }) => Some((destination, signed, out_of_range)),
                _ => None,
            },
        )
    }

    /// Everything one row declares apart from the width its precision states.
    ///
    /// The width itself is left out of every part of it, which is the whole
    /// point: what is left is what a narrow row and its wide twin have in
    /// common, so the two land in one group and are counted against each
    /// other. An access states its width and its value kind and both are
    /// dropped; a conversion states its destination and that is dropped while
    /// its source is kept; a lane states how many bytes it spans and how many
    /// of them the register holds, and only whether there is a lane at all
    /// and whether it carries a sign is kept.
    type Shape = (
        [Option<Bank>; crate::consts::SCHEMA_SLOTS],
        Option<crate::immediate::Immediate>,
        Option<(
            Direction,
            crate::access::AddressFamily,
            Option<crate::executable::AtomicOperation>,
            Option<crate::executable::ByteOrder>,
            u8,
        )>,
        Option<(Width, bool)>,
        Option<Option<bool>>,
    );

    /// Reads one row's shape, which is every declaration it carries but the
    /// width.
    fn shape(opcode: Opcode) -> Shape {
        (
            *banks(opcode).slots(),
            opcode.immediate(),
            opcode.access().map(|access| {
                (
                    access.direction,
                    access.family,
                    access.atomic,
                    access.order,
                    access.address_bytes,
                )
            }),
            match crate::convert::converted(opcode) {
                Some(crate::convert::Conversion::ToFloat {
                    source,
                    signed,
                    ..
                }) => Some((source, signed)),
                _ => None,
            },
            opcode.packed().map(|lane| lane.signed),
        )
    }
}
