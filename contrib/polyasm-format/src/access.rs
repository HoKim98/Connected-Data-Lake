//! What one memory opcode touches, read off the instruction registry.
//!
//! Which opcodes read the guest's linear memory, how wide each one is, how
//! wide the address it forms is, in what byte order, and what kind of value
//! crosses are facts about the instruction set. **They are declared on the
//! opcode itself**, in `opcode.rs`, beside the tag and the operand schema.
//! This module owns the vocabulary those declarations are written in and the
//! one accessor that reads them back.
//!
//! It did not start there. Three separate tables in this file claimed to say
//! which opcodes touch memory, and each is wrong in a way nothing detected: a
//! range whose end named the first opcode of the family it meant to include, so
//! ten guarded spellings answered "touches nothing"; a family list that missed
//! the registry's fourth guarded run for the same reason a second time; and a
//! completeness check proposed on top of [`OperandLayout`], which cannot serve,
//! because a guarded floating-point load addresses memory while carrying
//! `RegisterU32`. **A table beside the registry can be incomplete without
//! anything saying so.** Only the registry knows the whole set, so only the
//! registry can be made to answer for all of it, and now an opcode that says
//! nothing about memory says so because its row says so, not because a table
//! failed to reach it.
//!
//! **The address width is the opcode's.** The `O32`, `G32` and `G32Bne`
//! families form a thirty-two-bit address and the `O64` and `G64` families a
//! sixty-four-bit one, from the same operand bytes and the same registers.
//! That is where the width of a PolyASM address lives: not in the container
//! header, which would make a program one width throughout, and not in the
//! compiling host's pointer, which would let the machine that built a program
//! decide. One image can hold both, which is what it takes for a device that
//! can only name thirty-two bits and a host that names sixty-four to work on
//! the same program.
//!
//! [`OperandLayout`]: crate::executable::OperandLayout

pub use crate::consts::{
    ATOMIC_ADDRESS_BYTES, GUARDED_ADDRESS_SHIFT, GUARDED_BASE_SHIFT,
    GUARDED_BOUND_SHIFT, GUARDED_IMMEDIATE_MASK, GUARDED_REGISTER_MASK,
    GUARDED_REGISTERS, WHOLE_REGISTER_BYTES,
};

use crate::{
    executable::{AtomicOperation, ByteOrder, Opcode},
    register::Register,
};

/// How one memory opcode forms the address it touches.
///
/// Carried as a named set, because a machine
/// picks an addressing mode by what the family *is*, and an ordinal would
/// make that choice a comparison against a number whose meaning lives in the
/// registry's ordering.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AddressFamily {
    /// A base register plus a signed displacement.
    Offset,

    /// A base register plus a signed displacement, faulting on a null base.
    ///
    /// The name is the null check and not the absence of a register. This said
    /// "with no register" until three independent statements are held against
    /// it: the operand length this crate itself declares, which gives the
    /// schema six bytes, two registers and a displacement, the same as
    /// [`AddressFamily::Offset`]; the spelling these opcodes are taken from,
    /// whose zero mode is a base and an offset that faults when the base is
    /// null; and the lowering, which reads the second register as the
    /// base it addresses through. Only the sentence is wrong. The encoding,
    /// the lowering and this opcode's own bank each named that register, and a
    /// reader who believed the sentence would have left a live base out of
    /// everything that walks registers.
    ///
    /// What separates it from [`AddressFamily::Offset`] is the fault and not
    /// the operands: an offset access is emitted with no check, and this one
    /// has to answer for a base that is null.
    Zero,

    /// A base register and a displacement, held to a bound the opcode carries.
    ///
    /// The bound is what lets a machine emit the access without a separate
    /// range check, so a stage that proves accesses in range treats this
    /// family differently from the other two.
    Guarded,

    /// A base register, an index register shifted by the row's scale, and a
    /// signed displacement.
    ///
    /// The address every other family made the guest compute first. A walk
    /// over a real guest counted a hundred and twenty-five thousand two
    /// hundred and eighty-three accesses and found a hundred and seventeen
    /// thousand three hundred and six of them — ninety-three and a half in
    /// every hundred — taking their base from the instruction immediately
    /// before, which is an addition the guest spelled because no row could
    /// hold it. The displacement field of those rows was used nowhere at all,
    /// so the field existed and the addition it was meant to remove happened
    /// anyway.
    ///
    /// The scale is the shift and not the factor. A machine writes it where
    /// its own encoding puts one — x86 spends two bits of a SIB byte on
    /// exactly this shift, and an ARM addressing mode takes it as the `lsl`
    /// amount — so a shift arrives ready to place, while a factor would make
    /// every machine either compute a logarithm or match on the four values
    /// it admits, and a match inside a lowering is the shape the whole
    /// registry exists to remove. A machine whose addressing cannot reach the
    /// shift a row states refuses the row, the way one with no atomic of some
    /// width refuses that.
    Indexed,
}

/// The three registers a guarded address packs into its operand word.
///
/// A guarded access carries one register byte (the value), and a `u32`. Three
/// more registers ride inside that word, and until this type exists nothing in
/// the specification said so: the name `heap base` appeared nowhere in this
/// crate, every decoder read the word into an unsigned immediate and stopped,
/// and no consumer in the tree could recover a register from it at all.
///
/// **That is why they are unpacked here and promoted into a step's register
/// slots.** Register allocation, step replacement and a plugin renumbering
/// registers all walk the slots and nothing else, so a register living inside
/// an immediate is data to every one of them and is dropped without a word. The
/// packing is a requirement of the encoding, and a requirement of the encoding
/// does not survive the decode boundary, the same rule that turns a reserved
/// wire spelling into an `Option` the moment it is read.
///
/// The fields sit at the same three shifts in the `G32` and `G32Bne`
/// families, which differ only in what the low sixteen bits carry, so
/// recovering the registers never has to tell the two apart.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GuardedRegisters {
    /// The guest address the access is performed on and bounds-checked.
    pub address: Register,

    /// The base of the linear memory the guest address is taken from.
    pub base: Register,

    /// The bound the access is held to, or where that bound is read from.
    ///
    /// Which of the two it is belongs to the opcode: the `G32` families hold
    /// the byte limit in this register and the `G32Bne` families hold the
    /// host address the limit is loaded from. A reader recovering registers
    /// does not need to know; a reader that has to emit the check does, and
    /// asks the opcode.
    pub bound: Register,
}

impl GuardedRegisters {
    /// Recovers the three registers one guarded address word names.
    ///
    /// Answers nothing for a word whose field names no register. The mask
    /// leaves five bits and [`Register`] names a bank that wide, so the two
    /// agree today and the refusal is the same one [`Self::into_word`]
    /// answers from the other side — held there rather than in a fallback
    /// register nobody wrote.
    #[inline]
    pub const fn from_word(word: u32) -> Option<Self> {
        let (Some(address), Some(base), Some(bound)) = (
            field(PlacedField {
                word,
                shift: GUARDED_ADDRESS_SHIFT,
            }),
            field(PlacedField {
                word,
                shift: GUARDED_BASE_SHIFT,
            }),
            field(PlacedField {
                word,
                shift: GUARDED_BOUND_SHIFT,
            }),
        ) else {
            return None;
        };
        Some(Self {
            address,
            base,
            bound,
        })
    }

    /// Packs the three registers back into a word beside one immediate half.
    ///
    /// `immediate` is the low sixteen bits exactly as the opcode's own family
    /// spells them (one displacement in `G32`, a bound displacement and an
    /// access displacement in `G32Bne`), because what those bits mean is the
    /// opcode's answer and not this type's. Taking them assembled is
    /// what keeps this from having to tell the families apart.
    ///
    /// A register outside the file answers `None`. That refusal is real and
    /// not invented: a number above the mask would otherwise be truncated
    /// into some other register and the word would encode an access nobody
    /// wrote.
    #[inline]
    pub const fn into_word(self, immediate: u16) -> Option<u32> {
        let (Some(address), Some(base), Some(bound)) = (
            numbered(self.address),
            numbered(self.base),
            numbered(self.bound),
        ) else {
            return None;
        };
        let low = u32::from(immediate);
        Some(
            low | (address << GUARDED_ADDRESS_SHIFT)
                | (bound << GUARDED_BOUND_SHIFT)
                | (base << GUARDED_BASE_SHIFT),
        )
    }
}

/// Recovers the immediate half of one guarded address word.
///
/// The other side of [`GuardedRegisters::into_word`], and the reason a decoder
/// promoting the registers needs no mask of its own: it takes the three
/// registers from [`GuardedRegisters::from_word`] and the half from here, and
/// the two together are the whole word. What the half means is still the
/// opcode's (`G32` reads one displacement in it and `G32Bne` reads two), so
/// this hands back the bits and not a reading of them.
#[inline]
pub const fn guarded_immediate(word: u32) -> u16 {
    match u16::try_from(word & GUARDED_IMMEDIATE_MASK) {
        Ok(immediate) => immediate,
        Err(_) => 0,
    }
}

/// What one access does to the bytes it names.
///
/// A `bool` said this until the atomics are classified, and a `bool` cannot
/// say what an atomic read-modify-write does: it reads and writes the same
/// bytes indivisibly, and a reader that asked "is this a load" got an answer
/// that is true or false rather than wrong, then emitted half of it. An
/// enum makes the third case one a consumer has to name before it compiles.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Direction {
    /// The access reads the bytes and does not write them.
    Read,

    /// The access writes the bytes and does not read them.
    Write,

    /// The access reads, computes and writes the same bytes indivisibly.
    ///
    /// Only an atomic answers this. A machine that has no such instruction
    /// cannot spell it as a load followed by a store, because what makes it
    /// this rather than the two is that nothing observes the middle.
    ReadModifyWrite,
}

/// What kind of value one access moves.
///
/// The registry spells integer, floating-point and vector accesses in
/// separate runs, and what can be asked of each differs: only an integer load
/// names an extension, only a vector names a register that is the whole of
/// what it moves. This is where a fact that belongs to one kind lives, so a
/// reader of another kind cannot read it and get an answer that means
/// nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// An integer.
    Integer {
        /// Whether a narrow load fills the register with the sign it read.
        ///
        /// An eight-bit signed load and an eight-bit unsigned one are both
        /// one byte wide and are not the same instruction, so a machine that
        /// read only the width would spell one of them wrongly.
        signed: bool,
    },

    /// A floating-point value of this access's own width.
    ///
    /// Carries no sign: a float is not extended, and the bit pattern that
    /// crosses is the value.
    Float,

    /// A vector, described by its lanes rather than by one number.
    ///
    /// [`Access::width`] is the bytes the access touches in memory, because
    /// that is the number every reader of it asks for: a bounds check, a
    /// memory-port strobe, an eBPF size class and an interpreter's load all
    /// want what the address covers. For a widening load that is *not* the
    /// bytes the register receives (`VLoad8x8SZ` reads eight and defines
    /// sixteen), so the register side lives here instead of overloading the one
    /// field with two numbers.
    ///
    /// A plain vector move is the identity case: `lane_register_bytes` equals
    /// `lane_bytes`, and `lane_bytes * lanes` is the width. That the byte
    /// vectors fall out of the widening shape unchanged is what says the
    /// shape is the right one.
    Vector {
        /// How many bytes one lane occupies in memory.
        lane_bytes: u8,

        /// How many bytes one lane occupies in the register.
        ///
        /// Equal to `lane_bytes` for a plain move and wider for a widening
        /// load. A machine reads this to size the destination, and
        /// [`Access::width`] to size the address.
        lane_register_bytes: u8,

        /// How many lanes the access moves.
        lanes: u8,

        /// Whether a widening load fills each lane with the sign it read.
        ///
        /// False for a plain move, which widens nothing. It is per lane and
        /// not per access, which is why it cannot live beside the integer
        /// spelling of the same question.
        signed: bool,
    },
}

/// One access to the linear memory the guest addresses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Access {
    /// How many bytes wide the address this opcode forms is.
    ///
    /// Four or eight. It is the opcode's and not the image's: a machine
    /// deciding whether it can name the address at all reads this, and two
    /// records in one image may answer differently.
    pub address_bytes: u8,

    /// The atomic operation this access performs, absent where it performs
    /// none.
    ///
    /// `None` is the ordinary load or store. Where it is `Some`, the access
    /// is indivisible and a machine that has no atomic of that operation and
    /// width has to refuse the record rather than spell it as a plain access
    /// of the same [`Access::width`] and [`Access::family`], which it
    /// otherwise looks exactly like.
    pub atomic: Option<AtomicOperation>,

    /// What the access does to the bytes.
    pub direction: Direction,

    /// How the address is formed.
    pub family: AddressFamily,

    /// The order the bytes are read or written in, absent where one byte is.
    ///
    /// An `Option` because a one-byte access has no order to name, which is
    /// the same reason [`AtomicSpelling::byte_order`] answers one.
    /// Carrying it is what tells a big-endian spelling from its
    /// little-endian twin: the two are the same width, the same family and
    /// the same direction, and before this field the classification could
    /// not tell them apart at all. It simply did not answer for the
    /// big-endian run.
    ///
    /// [`AtomicSpelling::byte_order`]: crate::executable::AtomicSpelling::byte_order
    pub order: Option<ByteOrder>,

    /// How many bytes the access touches.
    pub width: Span,

    /// What kind of value crosses, and what only that kind carries.
    ///
    /// `signed` stood as a field of its own once, and it is not a question
    /// that can be asked of every access: a floating-point load does not sign
    /// extend and a vector load has no single sign. Answering `false` for
    /// those is the same shape of lie a `bool` direction told about a
    /// read-modify-write, not wrong, but not an answer either. Putting it
    /// inside the one variant it means something in makes a reader say
    /// which kind it is holding before it can ask.
    pub value: Value,

    /// Whether the value a load answers is the whole register.
    ///
    /// A narrow load leaves the rest of the register defined by the opcode
    /// rather than by the memory, so a machine that must clear or extend the
    /// remainder reads this instead of comparing the width to the word size.
    pub whole: bool,
}

/// How a memory run receives its byte extent.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RunExtent {
    /// One operand register supplies the byte count.
    Counted,

    /// The opcode fixes the byte count in its own contract.
    Fixed(Span),
}

/// A run of guest bytes whose length is counted or fixed by its opcode.
///
/// This is the other thing a row may say about memory, beside [`Access`]. An
/// access names one scalar or vector value; a run names a range whose extent
/// either arrives in an operand register or is fixed by the opcode. How the
/// run is spelled, aligned and scheduled is the machine's answer.
///
/// It states no operand order. Which register of a row is its count, its
/// destination and its source is the row's own operand schema, and every
/// machine now answers one method per row whose parameters carry exactly
/// that; a table of parts beside the schema was a second statement of the
/// same order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Run {
    /// How the run receives its byte extent.
    pub extent: RunExtent,

    /// What the operand named `destination` does to its run, absent where
    /// the row names no destination.
    pub destination: Option<Direction>,

    /// What the operand named `source` does to its run, absent where the row
    /// names no source.
    pub source: Option<Direction>,

    /// Whether the runs this row names are promised not to overlap.
    ///
    /// `None` where the row names one run, which has nothing to overlap. It
    /// is the one fact separating a copy from a move, and both spell the same
    /// operands at the same schema, so a machine reading anything else cannot
    /// tell them apart.
    pub disjoint: Option<bool>,

    /// How much of the register holding the fill value this row reads,
    /// absent where the row fills nothing.
    ///
    /// **The one thing the schema split could not say.** `CountedFill` names
    /// its second slot `fill` rather than an address, so the slot's *role* is
    /// declared — and a slot number is not a width. The `u8` in
    /// `fill: u8 = (register 1)` is the width of a register **number**, and
    /// [`crate::bank::banks`] answers which file that register is in. Neither
    /// says how many of its bits the fill is.
    ///
    /// It is the only thing separating the two spellings the world writes.
    /// `llvm.memset` takes its fill as an `i8`; libc `memset` takes an
    /// `int`. A machine that reads the whole register writes the upper bits
    /// of whatever sat there into guest memory when the value arrived narrow,
    /// and a machine that reads one byte drops bits the caller meant to pass.
    /// Both compile, both run, and until this column existed there was
    /// nowhere to ask which is right — so no judge in this tree could hold
    /// any machine to either.
    ///
    /// A row states [`Span::One`] here to read the low byte and nothing
    /// above it.
    pub fill: Option<Span>,
}

/// The named facts that declare one copy operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CopyRun {
    /// How the source and destination receive their common byte extent.
    pub extent: RunExtent,

    /// Whether the source and destination are promised not to overlap.
    pub disjoint: bool,
}

/// What one row of the registry does to the guest's linear memory.
///
/// Two shapes and not one, because a scalar or vector [`Access`] and a memory
/// run are not the same question read at different widths: an access answers
/// a byte order and a value kind, while a run answers its range extent and
/// overlap promise. Carrying both in the registry's single memory column keeps
/// "does this row touch memory" one question with one answer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Touch {
    /// One access of a width the opcode names.
    Access(Access),

    /// A run of bytes whose extent is counted or fixed.
    Run(Run),

    /// Every run one in-memory operator descriptor names.
    ///
    /// The row's one register holds the guest address of a descriptor, and
    /// [`crate::operator::runs`] answers the descriptor's own words and each
    /// operand run it names, in the direction its role names. The extents
    /// live in guest memory, so the registry states the reader and the
    /// descriptor states the bytes.
    Described,
}

/// Declares the runs of one operator descriptor, for a row of the opcode
/// registry.
pub const fn described() -> Touch {
    Touch::Described
}

/// Declares a copy between two runs, for a row of the opcode registry.
///
/// `disjoint` is the promise the guest made, and the only thing that separates
/// the two rows this declares.
pub const fn copies(copy: CopyRun) -> Touch {
    let CopyRun { extent, disjoint } = copy;
    Touch::Run(Run {
        extent,
        destination: Some(Direction::Write),
        source: Some(Direction::Read),
        disjoint: Some(disjoint),
        fill: None,
    })
}

/// Declares a fill of one run, for a row of the opcode registry.
pub const fn fills(fill: Span) -> Touch {
    Touch::Run(Run {
        extent: RunExtent::Counted,
        destination: Some(Direction::Write),
        source: None,
        disjoint: None,
        fill: Some(fill),
    })
}

/// Declares a comparison of two runs, for a row of the opcode registry.
///
/// The only counted run that answers a register, and the only one that reads
/// where the others write. Both runs are read, so nothing is promised about
/// their overlap: reading the same bytes twice is not a hazard.
pub const fn compares() -> Touch {
    Touch::Run(Run {
        extent: RunExtent::Counted,
        destination: None,
        source: None,
        disjoint: Some(false),
        fill: None,
    })
}

/// Where one register field sits inside a guarded address word.
///
/// Two `u32` side by side, and the compiler had nothing to say about a call
/// that handed the shift where the word belonged. Named, it does.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct PlacedField {
    /// The guarded address word the field is read out of.
    word: u32,

    /// How far up the word the field begins.
    shift: u32,
}

/// Reads one register field out of a guarded address word.
///
/// The mask leaves five bits, so the narrowing cannot lose anything and
/// [`Register`] names every value it leaves. Both refusals are therefore
/// unreached today and neither is invented: one is the narrowing's and the
/// other is the register file's own answer to a number it does not name, and
/// answering some register instead would put a name nobody wrote into a slot
/// a rewrite then trusts.
const fn field(placed: PlacedField) -> Option<Register> {
    let PlacedField { word, shift } = placed;
    match u8::try_from((word >> shift) & GUARDED_REGISTER_MASK) {
        Ok(number) => Register::named(number),
        Err(_) => None,
    }
}

/// Widens one register number if the guarded word's field can hold it.
///
/// A register number is carried at `u8` and the word is read at `u32`, so the
/// widening itself cannot fail and the only refusal here is the real one: a
/// number the five-bit field has no room for.
const fn numbered(register: Register) -> Option<u32> {
    let number = u32::from(register.number());
    if number > GUARDED_REGISTER_MASK {
        return None;
    }
    Some(number)
}

/// How many bytes of guest memory one access touches.
///
/// A closed name and not a number, because the set is closed: the registry's
/// two hundred and six accessing rows touch one, two, four, eight, sixteen,
/// thirty-two or sixty-four bytes and nothing else. Three, five, six and
/// seven are not merely absent from the rows — no addressing this format
/// carries can form them, and a machine handed a `7` had to decide for itself
/// whether that was a row it could not spell or a row nobody had written yet.
///
/// The number was a `u8`, and the cost of that is what a reader must do with
/// a value outside the set. Every consumer answered it differently and none
/// of them could answer it well: one crate turned three of its total calls
/// into `Result` so it could refuse a width it had no way to receive, and the
/// refusals are unreachable arms that no judge can reach either. A closed
/// name deletes the question — there is no eighth width to refuse — and those
/// calls go back to being total.
///
/// The variants are named for the count and not numbered, because a
/// discriminant is a second statement of the same thing and
/// [`Span::bytes`] is the one that answers.
///
/// # Why this stays one name of seven
///
/// It was asked whether this should split into a scalar name of four and a
/// vector name of four, so that a call written for scalar accesses would be
/// total on its own domain rather than refusing three of the seven. The
/// registry answers no, and the answer is a count: **fifty scalar rows and
/// six vector rows both carry `Eight`.** The two sets share a member, so a
/// split gives one width two spellings, `width == Eight` stops having an
/// answer, and every consumer holding an access has to know which half it
/// came from before it can compare. That is one role turned into two names —
/// the shape this crate spends itself removing — paid for by every reader to
/// spare three call sites a refusal.
///
/// The narrowing a scalar call wants is [`crate::width::fits_register`],
/// which answers whether a scalar register can carry the span at all. A
/// consumer holding a whole [`Access`] has a better one
/// still: [`Access::value`] already says whether the value crossing is an
/// integer, a float or a vector, and a call reached only through a scalar
/// value kind is total without asking anything.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Span {
    /// One byte.
    One,

    /// Two bytes.
    Two,

    /// Four bytes.
    Four,

    /// Eight bytes, which is one whole register.
    Eight,

    /// Sixteen bytes, which is the narrow vector.
    Sixteen,

    /// Thirty-two bytes.
    ThirtyTwo,

    /// Sixty-four bytes.
    SixtyFour,
}

impl Span {
    /// Answers how many bytes this span is.
    #[inline]
    #[must_use]
    pub const fn bytes(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Four => 4,
            Self::Eight => 8,
            Self::Sixteen => 16,
            Self::ThirtyTwo => 32,
            Self::SixtyFour => 64,
        }
    }

    /// Answers those same bytes as a count of bits.
    ///
    /// Widened before the multiplication, because sixty-four bytes are five
    /// hundred and twelve bits and a byte count cannot hold it. Three
    /// machines wrote this product themselves and one of them wrote it in a
    /// `u8`.
    #[inline]
    #[must_use]
    pub const fn bits(self) -> u32 {
        u32::from(self.bytes()).wrapping_mul(u8::BITS)
    }

    /// Answers whether an access of this span names a byte order.
    ///
    /// A single byte has no order to name, and answering `Little` for it
    /// would be a fact nothing established.
    #[inline]
    #[must_use]
    pub const fn is_ordered(self) -> bool {
        !matches!(self, Self::One)
    }

    /// Answers whether an access of this span fills the register it lands in.
    #[inline]
    #[must_use]
    pub const fn is_whole_register(self) -> bool {
        self.bytes() >= WHOLE_REGISTER_BYTES
    }

    /// Answers how many lanes of `lane` this span holds.
    ///
    /// The lane count is derived and never declared beside the span, so a row
    /// cannot state a geometry that disagrees with the width it also states.
    /// It was the other way round — the row declared the lane width and the
    /// lane count and the span was their product — and the product is the
    /// number every reader of an access actually wants, so the derivation now
    /// runs the way the readers do.
    #[inline]
    #[must_use]
    pub const fn lanes_of(self, lane: Span) -> u8 {
        self.bytes() / lane.bytes()
    }
}

/// A byte order and the span it was stated for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Ordered {
    /// How wide the access is.
    span: Span,

    /// The order the row stated.
    order: ByteOrder,
}

/// Answers the byte order an access of one span names, or `None` for one
/// byte.
///
/// Written once because every constructor below answers it the same way, and
/// a registry row therefore never states it for a byte-wide access.
const fn byte_order(ordered: Ordered) -> Option<ByteOrder> {
    let Ordered { span, order } = ordered;
    if span.is_ordered() { Some(order) } else { None }
}

/// Declares one integer access, for a row of the opcode registry.
///
/// The four constructors below are what a registry row says its answer with.
/// They take the facts a row differs in and derive the two that never differ:
/// a one-byte access names no byte order, and a load fills the register it
/// answers exactly when it is at least [`WHOLE_REGISTER_BYTES`] wide, which
/// is the same rule for an integer, a float and a vector alike.
///
/// They answer a [`Touch`] and not an [`Access`] so that the registry keeps
/// **one** memory column. A second column would be a second place a row could
/// say it touches memory, and then "this row said nothing" would no longer be
/// the whole answer -- which is the one property this module exists to hold.
pub const fn integer(access: IntegerAccess) -> Touch {
    let IntegerAccess {
        direction,
        family,
        address_bytes,
        width,
        signed,
        order,
    } = access;
    Touch::Access(Access {
        address_bytes,
        atomic: None,
        direction,
        family,
        order: byte_order(Ordered { span: width, order }),
        value: Value::Integer { signed },
        whole: width.is_whole_register(),
        width,
    })
}

/// What a registry row states about one integer access.
///
/// Six facts, and two of them are a bare `4` and a bare `false` when they are
/// written as positions: nothing in the call said which number was the address
/// width and which flag was the sign. Named, a row says both out loud.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IntegerAccess {
    /// Whether the instruction reads memory, writes it, or does both.
    pub direction: Direction,

    /// How the instruction forms its address.
    pub family: AddressFamily,

    /// How many bytes wide the address operand is.
    pub address_bytes: u8,

    /// How many bytes of guest memory the access touches.
    pub width: Span,

    /// Whether a load narrower than the register keeps its sign.
    pub signed: bool,

    /// The byte order the access reads or writes in.
    pub order: ByteOrder,
}

/// Declares one floating-point access, for a row of the opcode registry.
pub const fn float(access: FloatAccess) -> Touch {
    let FloatAccess {
        direction,
        family,
        address_bytes,
        width,
        order,
    } = access;
    Touch::Access(Access {
        address_bytes,
        atomic: None,
        direction,
        family,
        order: byte_order(Ordered { span: width, order }),
        value: Value::Float,
        whole: width.is_whole_register(),
        width,
    })
}

/// What a registry row states about one floating-point access.
///
/// The same facts an [`IntegerAccess`] states less the sign, which a float
/// has no reading for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FloatAccess {
    /// Whether the instruction reads memory or writes it.
    pub direction: Direction,

    /// How the instruction forms its address.
    pub family: AddressFamily,

    /// How many bytes wide the address operand is.
    pub address_bytes: u8,

    /// How many bytes of guest memory the access touches.
    pub width: Span,

    /// The byte order the access reads or writes in.
    pub order: ByteOrder,
}

/// Declares one vector access, for a row of the opcode registry.
///
/// The lane count is `width / lane`, and no number the row states, so a row
/// cannot declare a geometry that disagrees with the width it also declares.
///
/// It used to run the other way — the row stated the lane width and the lane
/// count and the memory width was their product — and that made the width the
/// one thing a row could not name. Every reader of an access wants the width,
/// and it is the width that is a [`Span`], so the row states it and the count
/// comes out.
pub const fn vector(packing: Packing) -> Touch {
    let Packing {
        direction,
        family,
        address_bytes,
        width,
        lane,
        lane_register_bytes,
        signed,
    } = packing;
    Touch::Access(Access {
        address_bytes,
        atomic: None,
        direction,
        family,
        order: byte_order(Ordered {
            span: lane,
            order: ByteOrder::Little,
        }),
        value: Value::Vector {
            lane_bytes: lane.bytes(),
            lane_register_bytes,
            lanes: width.lanes_of(lane),
            signed,
        },
        whole: width.is_whole_register(),
        width,
    })
}

/// What one vector access declares, field by field.
///
/// **A struct because two of these are the same type and next to each
/// other.** `width` and `lane` are both [`Span`], so a positional call
/// spelling them the wrong way round compiles and runs: `Sixteen` bytes of
/// `One`-byte lanes is sixteen lanes, and `One` byte of `Sixteen`-byte lanes
/// is zero — a geometry no register has, written into the registry with
/// nothing said.
///
/// That was a live silence in this file, introduced in the same change that
/// gave the width a closed name. Every other constructor here takes
/// arguments of types that cannot be confused with one another; this one
/// could, and the fix is the one the whole crate is being held to — name the
/// fields and let the compiler read them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Packing {
    /// What the access does to the bytes.
    pub direction: Direction,

    /// How the address is formed.
    pub family: AddressFamily,

    /// How many bytes wide the address this opcode forms is.
    pub address_bytes: u8,

    /// How many bytes of guest memory the access touches in all.
    pub width: Span,

    /// How many bytes one lane of it occupies.
    pub lane: Span,

    /// How many bytes each lane fills in the register it lands in.
    pub lane_register_bytes: u8,

    /// Whether a lane narrower than the register keeps its sign.
    pub signed: bool,
}

/// Declares one atomic access, for a row of the opcode registry.
///
/// An atomic forms its address the one way the encoding allows (a base register
/// and a signed thirty-two-bit displacement), so a row states the operation,
/// the direction and the width and nothing else.
pub const fn atomic(access: AtomicAccess) -> Touch {
    let AtomicAccess {
        operation,
        direction,
        width,
        order,
    } = access;
    Touch::Access(Access {
        address_bytes: ATOMIC_ADDRESS_BYTES,
        atomic: Some(operation),
        direction,
        family: AddressFamily::Offset,
        order: byte_order(Ordered { span: width, order }),
        value: Value::Integer { signed: false },
        whole: width.is_whole_register(),
        width,
    })
}

/// What a registry row states about one atomic access.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AtomicAccess {
    /// Which read-modify-write the instruction performs.
    pub operation: AtomicOperation,

    /// Whether the instruction reads memory, writes it, or does both.
    pub direction: Direction,

    /// How many bytes of guest memory the access touches.
    pub width: Span,

    /// The byte order the access reads or writes in.
    pub order: ByteOrder,
}

/// Answers the access one opcode performs, or `None` where it performs none.
///
/// A delegation, because the answer is declared on the opcode itself. A
/// family table walked at every call stood here once, and it is
/// wrong three times in three different ways before this becomes a question
/// the registry answers: it is the only place that knows the whole set, so it
/// is the only place a missing answer is visible.
///
/// `None` is the ordinary answer for every arithmetic, transfer and control
/// opcode, so this is an `Option`: an opcode that
/// touches no memory is not an error anywhere that asks.
///
/// It is also `None` for the run rows, which describe ranges rather than one
/// scalar or vector value. What such a row does is [`run`].
#[inline]
pub const fn access(opcode: Opcode) -> Option<Access> {
    opcode.access()
}

/// Answers the memory run one opcode moves, or `None` where it moves none.
///
/// The other half of [`access`], and a delegation for the same reason: both
/// read the registry's one memory column, so an opcode that touches memory
/// answers exactly one of the two and an opcode that does not answers neither.
#[inline]
pub const fn run(opcode: Opcode) -> Option<Run> {
    opcode.run()
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::bank::Bank;
    use crate::executable::{AtomicOperation, ByteOrder, OperandLayout};
    use crate::width::Width;

    /// [`GUARDED_REGISTER_MASK`] in the width a register number is held at.
    ///
    /// The mask is a `u32` because it is applied to the word; a test that
    /// builds register numbers needs the same bound as a `u8`, and the second
    /// arm cannot be reached because the mask is five bits.
    const GUARDED_REGISTER_MASK_U8: u8 =
        match u8::try_from(GUARDED_REGISTER_MASK) {
            Ok(mask) => mask,
            Err(_) => 0,
        };

    /// Every spelling of the six uniform integer families answers.
    ///
    /// This walks the registry's own numbering and checks the shape the
    /// registry declares.
    #[test]
    fn every_uniform_family_answers_all_ten_of_its_spellings() {
        for (first, family, address_bytes) in [
            (Opcode::XLoad8U32O32, AddressFamily::Offset, 4),
            (Opcode::XLoad8U32Z, AddressFamily::Zero, 4),
            (Opcode::XLoad8U32G32, AddressFamily::Guarded, 4),
            (Opcode::XLoad8U32G32Bne, AddressFamily::Guarded, 4),
            (Opcode::XLoad8U32O64, AddressFamily::Offset, 8),
            (Opcode::XLoad8U32G64, AddressFamily::Guarded, 8),
        ] {
            for local in 0..10 {
                let opcode = Opcode::from_tag(first.tag() + local)
                    .expect("a family's ten spellings are all declared");
                let shape = access(opcode).expect("a family member accesses");

                assert_eq!(shape.family, family);
                assert_eq!(shape.address_bytes, address_bytes);
                assert_eq!(
                    shape.direction,
                    if local < 6 {
                        Direction::Read
                    } else {
                        Direction::Write
                    }
                );
            }
        }
    }

    #[test]
    fn the_guarded_families_are_accesses_and_not_nothing() {
        for opcode in [Opcode::XLoad8U32G32, Opcode::XStore64LeG32] {
            let shape = access(opcode).expect("a guarded access accesses");

            assert_eq!(shape.family, AddressFamily::Guarded);
            assert_eq!(shape.address_bytes, 4);
        }
        for opcode in [Opcode::XLoad8U32G64, Opcode::XStore64LeG64] {
            let shape = access(opcode).expect("a guarded access accesses");

            assert_eq!(shape.family, AddressFamily::Guarded);
            assert_eq!(shape.address_bytes, 8);
        }
    }

    /// Every integer load that widens names its signed twin, in the same
    /// family, at the same address width, in the same byte order.
    ///
    /// # What this exists to answer
    ///
    /// eBPF's `ldxsw` reads four bytes and fills a sixty-four-bit register
    /// with the sign it read. PolyASM spelled no such row, and the open
    /// question was whether that is what this format *means* or a row nobody
    /// wrote.
    ///
    /// It was a row nobody wrote. [`integer`] takes `signed` as a fact of its
    /// own and derives `whole` from the width alone, so
    /// `integer(Read, Offset, 8, 4, true, ByteOrder::Little)` is a shape this
    /// module already built elsewhere: a four-byte load, sign-filled,
    /// defining the whole register. Nothing refused it. It was simply absent,
    /// while the one-byte and two-byte loads beside it each had their twin in
    /// every family. The registry now names it in all seven places a
    /// four-byte unsigned load stands, and this walk is what holds the halves
    /// together.
    ///
    /// # Why the grouping is this fine
    ///
    /// Counting twins by width alone would let a row added to one family and
    /// forgotten in another pass, because a surplus in one family covers a
    /// shortfall in the next. The family, the address width and the byte
    /// order are the three things that separate two loads of the same width
    /// into two different rows, so the pairing is asked of each of those
    /// groups on its own.
    ///
    /// A load of the register's own width names no extension and is not
    /// counted: there is nothing above it to fill. A one-byte load names no
    /// byte order, so its group's order is [`None`] and the two orders do not
    /// split it.
    #[test]
    fn every_widening_integer_load_names_its_signed_twin() {
        let every = (0..=u16::MAX).filter_map(Opcode::from_tag);
        let mut widening = Vec::new();
        for opcode in every {
            let Some(shape) = access(opcode) else {
                continue;
            };
            let Value::Integer { signed } = shape.value else {
                continue;
            };
            if shape.direction != Direction::Read
                || shape.atomic.is_some()
                || shape.width.bits() >= Width::Whole.bits()
            {
                continue;
            }
            widening.push((
                (shape.family, shape.address_bytes, shape.order, shape.width),
                signed,
            ));
        }
        let mut groups = Vec::new();
        for (group, _) in &widening {
            if !groups.contains(group) {
                groups.push(*group);
            }
        }
        assert!(
            !groups.is_empty(),
            "no widening integer load answers at all, so this pairing is \
             vacuous"
        );
        for group in groups {
            let counted = |wanted: bool| {
                widening
                    .iter()
                    .filter(|(held, signed)| {
                        *held == group && *signed == wanted
                    })
                    .count()
            };
            let (family, address_bytes, order, width) = group;
            assert_eq!(
                counted(false),
                counted(true),
                "a {width:?} {order:?} load addressed as {family:?} through \
                 {address_bytes} bytes has an unsigned spelling with no signed \
                 twin, or the other way about"
            );
        }
    }

    /// The word-wide signed loads are the row `ldxsw` means, in every family.
    ///
    /// The pairing walk above would stay green if both halves of a group
    /// vanished together, so the rows themselves are named here: an
    /// unsigned four-byte load stands in seven places, and each of the seven
    /// now has the sign-filled spelling beside it.
    #[test]
    fn the_word_wide_signed_load_stands_in_every_family() {
        for opcode in [
            Opcode::XLoad32LeS64O32,
            Opcode::XLoad32LeS64Z,
            Opcode::XLoad32LeS64G32,
            Opcode::XLoad32LeS64G32Bne,
            Opcode::XLoad32LeS64O64,
            Opcode::XLoad32LeS64G64,
            Opcode::XLoad32BeS64O32,
        ] {
            let shape = access(opcode).expect("a word-wide load accesses");

            assert_eq!(shape.direction, Direction::Read);
            assert_eq!(shape.width.bytes(), WHOLE_REGISTER_BYTES);
            assert_eq!(shape.value, Value::Integer { signed: true });
            assert!(
                shape.whole,
                "a sign-filled word leaves nothing above it undefined"
            );
        }
        assert_eq!(
            access(Opcode::XLoad32BeS64O32).and_then(|shape| shape.order),
            Some(ByteOrder::Big)
        );
        assert_eq!(
            access(Opcode::XLoad32LeS64O64).map(|shape| shape.address_bytes),
            Some(8)
        );
    }

    /// No row writes memory from anything but a register, and that is the
    /// shape of the instruction set rather than a row nobody wrote.
    ///
    /// # What this exists to answer
    ///
    /// eBPF's ST class writes the instruction's own immediate straight into
    /// memory, and the same question that found `ldxsw` has to be asked of
    /// it: is PolyASM's silence a meaning, or a second gap?
    ///
    /// # It is a meaning, and here is what separates the two
    ///
    /// `ldxsw` was a gap because everything but the row already stood.
    /// [`integer`] built the shape, the one-byte and two-byte loads carried
    /// the same sign at every family, and one row closed it.
    ///
    /// Nothing of the sort stands for an immediate store. [`Value`] names
    /// what *kind* crosses and never where it comes from, so an access
    /// carrying an immediate is a field this type has not got, not a variant
    /// it is missing; the schema that would hold a base, a displacement and a
    /// value is not among the two every store uses; and a machine is directed
    /// through a store that takes the value in a register slot, so no machine
    /// in the tree has anywhere to read an immediate from. An immediate store
    /// changes what an access *is*. Its absence is therefore the statement
    /// that a value reaching memory is a register's, and eBPF's ST class is
    /// two PolyASM steps: the constant into a register, and the store.
    ///
    /// # What is pinned
    ///
    /// Both halves. Every plain write names its value in its first slot, and
    /// every plain write carries exactly the operands its own family's load
    /// carries: the same number of named slots and the same one reading of
    /// the same one immediate field. That last is the decisive one, because
    /// [`Opcode::immediate`] answers **one** reading for **one** field. A
    /// store carrying both a displacement and a stored constant needs two,
    /// and one of the two would then reach every machine with no declared
    /// reading at all. The day somebody adds one, this reddens and the
    /// paragraph above has to be rewritten rather than quietly outlived.
    ///
    /// The two guarded floating-point rows are why the schemas themselves are
    /// not compared: `Fload32LeG32` carries `RegisterU32` and `Fstore32LeG32`
    /// carries `U32Register`, which is the same two operands in the order a
    /// store puts them. Comparing the schema names would call that an
    /// operand a load has not got, which it is not.
    ///
    /// The atomics are left to `bank`'s own walk, which is where their slots
    /// are pinned. `AtomicStoreI8` answers nothing in its first slot because
    /// an atomic store has no destination, so the first slot is the wrong
    /// question to ask of it and asking it anyway would fail on a row that
    /// carries no immediate either.
    #[test]
    fn every_store_takes_its_value_from_a_register_and_never_an_immediate() {
        let kind = |value: Value| match value {
            Value::Integer { .. } => Bank::Integer,
            Value::Float => Bank::Float,
            Value::Vector { .. } => Bank::Vector,
        };
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        for tag in 0..=u16::MAX {
            let Some(opcode) = Opcode::from_tag(tag) else {
                continue;
            };
            let Some(shape) = access(opcode) else {
                continue;
            };
            if shape.atomic.is_some() {
                continue;
            }
            let group = (
                shape.family,
                shape.address_bytes,
                shape.order,
                shape.width,
                kind(shape.value),
            );
            match shape.direction {
                Direction::Read => reads.push((group, opcode)),
                Direction::Write | Direction::ReadModifyWrite => {
                    writes.push((group, opcode));
                }
            }
        }

        assert!(
            !writes.is_empty(),
            "no row writes memory, so this says nothing"
        );
        for (group, opcode) in &writes {
            assert!(
                opcode.banks().slots()[0].is_some(),
                "{opcode:?} writes memory and names no register to write from"
            );
            let twins: Vec<Opcode> = reads
                .iter()
                .filter(|(held, _)| held == group)
                .map(|(_, read)| *read)
                .collect();

            assert!(
                !twins.is_empty(),
                "{opcode:?} writes a shape no load reads, so there is nothing \
                 to hold its operands against"
            );
            for twin in twins {
                assert_eq!(
                    opcode.banks().named(),
                    twin.banks().named(),
                    "{opcode:?} names a different number of slots than \
                     {twin:?}, which reads the same shape"
                );
                assert_eq!(
                    opcode.immediate(),
                    twin.immediate(),
                    "{opcode:?} reads its immediate field differently from \
                     {twin:?}, which reads the same shape"
                );
            }
        }
    }

    #[test]
    fn an_opcode_outside_every_family_touches_no_memory() {
        assert_eq!(access(Opcode::Nop), None);
        assert_eq!(access(Opcode::Ret), None);
    }

    #[test]
    fn every_atomic_but_the_fence_touches_memory() {
        let first = Opcode::AtomicLoadI8.tag();
        let last = Opcode::AtomicFence.tag();
        for tag in first..last {
            let opcode =
                Opcode::from_tag(tag).expect("the atomic run is contiguous");
            let shape = access(opcode).expect("an atomic touches memory");

            assert!(shape.atomic.is_some());
            assert_eq!(shape.family, AddressFamily::Offset);
            assert_eq!(shape.address_bytes, 4);
            assert!(
                matches!(
                    shape.width,
                    Span::One | Span::Two | Span::Four | Span::Eight
                ),
                "{opcode:?} is an atomic at a span no atomic instruction of \
                 any target this tree writes carries",
            );
        }
    }

    /// The fence orders accesses and performs none, so it answers `None`.
    #[test]
    fn the_fence_is_not_an_access() {
        assert_eq!(access(Opcode::AtomicFence), None);
    }

    /// A read-modify-write is the case a `bool` could not carry.
    #[test]
    fn an_atomic_says_which_of_the_three_things_it_does() {
        let read = access(Opcode::AtomicLoadI32Little).expect("a load");
        let write = access(Opcode::AtomicStoreI32Little).expect("a store");
        let both = access(Opcode::AtomicAddI32Little).expect("an add");

        assert_eq!(read.direction, Direction::Read);
        assert_eq!(write.direction, Direction::Write);
        assert_eq!(both.direction, Direction::ReadModifyWrite);
        assert_eq!(both.atomic, Some(AtomicOperation::Add));
        assert_eq!(both.width, Span::Four);
    }

    /// The spelling order is ascending width, little before big, and a table
    /// built alphabetically instead would pair these two the other way round.
    #[test]
    fn the_spelling_order_is_by_width_and_not_by_name() {
        let narrow = access(Opcode::AtomicLoadI16Little).expect("two bytes");
        let wide = access(Opcode::AtomicLoadI64Big).expect("eight bytes");

        assert_eq!(narrow.width, Span::Two);
        assert_eq!(wide.width, Span::Eight);
        assert!(
            Opcode::AtomicLoadI16Little.tag() < Opcode::AtomicLoadI16Big.tag()
        );
    }

    /// Pins exactly how many opcodes answer, and in which shape.
    ///
    /// This is what makes "the classification now answers more" a checkable
    /// statement a test reads. A consumer that admits only the plain
    /// unguarded four-byte families sees thirty-three spellings, twenty of
    /// them unchanged by the atomics being classified: the two after those
    /// are the word-wide signed loads of the offset and zero families, and
    /// the eleven after that are the indexed family at the narrow address
    /// width. Every one of them is a row the registry gained and none is a
    /// reclassification.
    #[test]
    fn the_answered_set_is_exactly_the_families_and_the_atomics() {
        let mut plain = 0;
        let mut atomics = 0;
        let mut unguarded_narrow_plain = 0;
        for tag in 0..=u16::MAX {
            let Some(opcode) = Opcode::from_tag(tag) else {
                continue;
            };
            let Some(shape) = access(opcode) else {
                continue;
            };
            if shape.atomic.is_some() {
                atomics += 1;
                assert_eq!(shape.family, AddressFamily::Offset);
                assert_eq!(shape.address_bytes, 4);
            } else {
                plain += 1;
                if shape.address_bytes == 4
                    && !matches!(shape.family, AddressFamily::Guarded)
                    && matches!(shape.value, Value::Integer { .. })
                    && !matches!(shape.order, Some(ByteOrder::Big))
                {
                    unguarded_narrow_plain += 1;
                }
            }
        }

        assert_eq!(plain, 130);
        assert_eq!(atomics, 98);
        assert_eq!(unguarded_narrow_plain, 33);
    }

    /// Holds every addressed opcode to having an answer.
    ///
    /// Every addressing layout in the registry is described, so this is a
    /// completeness check. It is not the
    /// whole of the memory surface (the guarded floating-point four address
    /// memory while carrying `RegisterU32`, so the layout is not a statement of
    /// what touches memory and cannot be one), but every opcode that does carry
    /// an addressing layout is answered, and an addressed opcode added without
    /// an answer fails here rather than reaching a machine as "this touches
    /// nothing".
    ///
    /// The registry's memory opcodes are not all laid out as families of ten.
    /// The big-endian integer forms, the floating-point loads and stores and
    /// the vector accesses each occupy runs of their own shape, which is why
    /// a family table outside the registry could not reach them and why the
    /// answer moved onto the row. Every one of them now states an access, so
    /// this test has nothing to permit: an addressed opcode arriving without
    /// one is a hole, and an unstated hole is how the guarded family went
    /// missing.
    #[test]
    fn the_memory_opcodes_this_classification_does_not_describe() {
        let mut undescribed = Vec::new();
        for tag in 0..=u16::MAX {
            let Some(opcode) = Opcode::from_tag(tag) else {
                continue;
            };
            let addressed = matches!(
                opcode.operand_layout(),
                OperandLayout::AddressOffsetLoad
                    | OperandLayout::AddressOffsetStore
                    | OperandLayout::AddressGuardedLoad
                    | OperandLayout::AddressGuardedStore
                    | OperandLayout::AddressIndexedLoad
                    | OperandLayout::AddressIndexedStore
            );
            if addressed && access(opcode).is_none() {
                undescribed.push(opcode);
            }
        }

        assert!(
            undescribed.is_empty(),
            "an addressed opcode arrived undescribed: {undescribed:?}"
        );
        for opcode in [
            Opcode::XLoad16BeU32O32,
            Opcode::Fload32LeO32,
            Opcode::VectorLoadX128,
            Opcode::XLoad8U32G32Bne,
        ] {
            assert!(!undescribed.contains(&opcode));
        }
    }

    /// The indexed family and the indexed schemas name one set of rows.
    ///
    /// Two readings that share no statement. The memory column says a row
    /// forms its address from a base, an index and a shift; the operand
    /// schema says a row hands over five operands with an index and a scale
    /// among them. A row given one and not the other is the hole this crate
    /// keeps finding: a machine reading the schema would emit an addressing
    /// mode the access column never declared, or a machine reading the
    /// column would look for an index operand the row does not hand over.
    ///
    /// The direction is read off the schema too, so a load declared as a
    /// write is named here rather than in whichever machine wrote the
    /// register the other way round.
    #[test]
    fn the_indexed_family_and_the_indexed_schemas_are_one_set() {
        let mut by_family = Vec::new();
        let mut by_schema = Vec::new();
        let mut loads = 0;
        let mut stores = 0;
        let mut narrow = 0;
        for opcode in (0..=u16::MAX).filter_map(Opcode::from_tag) {
            if access(opcode)
                .is_some_and(|shape| shape.family == AddressFamily::Indexed)
            {
                by_family.push(opcode);
            }
            match opcode.operand_layout() {
                OperandLayout::AddressIndexedLoad => {
                    by_schema.push(opcode);
                    loads += 1;
                    assert_eq!(
                        access(opcode).map(|shape| shape.direction),
                        Some(Direction::Read),
                        "{opcode:?} is spelled a load and declared otherwise",
                    );
                }
                OperandLayout::AddressIndexedStore => {
                    by_schema.push(opcode);
                    stores += 1;
                    assert_eq!(
                        access(opcode).map(|shape| shape.direction),
                        Some(Direction::Write),
                        "{opcode:?} is spelled a store and declared otherwise",
                    );
                }
                _ => {}
            }
            if access(opcode).is_some_and(|shape| {
                shape.family == AddressFamily::Indexed
                    && shape.address_bytes == 4
            }) {
                narrow += 1;
            }
        }

        assert_eq!(
            by_family, by_schema,
            "the rows the memory column calls indexed are not the rows the \
             operand schema hands an index to",
        );
        assert_eq!(
            (loads, stores, narrow),
            (14, 8, 11),
            "the indexed family is not the shape the registry declares",
        );
    }

    /// A byte-vector move is the identity case of the widening shape.
    ///
    /// `lane_register_bytes` equal to `lane_bytes` means nothing widens, and
    /// `lane_bytes * lanes` is the memory width. If the lane shape are the
    /// wrong model for these, this is where it would show: the number a
    /// bounds check reads would stop matching the register the move fills.
    #[test]
    fn a_byte_vector_move_widens_nothing_and_its_lanes_are_its_width() {
        for (opcode, bytes) in [
            (Opcode::VectorLoadX128, Span::Sixteen),
            (Opcode::VectorLoadX256, Span::ThirtyTwo),
            (Opcode::VectorLoadX512, Span::SixtyFour),
        ] {
            let shape = access(opcode).expect("a vector move accesses");

            assert_eq!(shape.width, bytes);
            assert_eq!(
                shape.value,
                Value::Vector {
                    lane_bytes: 1,
                    lane_register_bytes: 1,
                    lanes: bytes.bytes(),
                    signed: false,
                }
            );
        }
    }

    /// The six widening vector loads read half a register and define a whole
    /// one.
    ///
    /// The case the lane shape exists for, and the case a single width could
    /// not carry: eight bytes cross the address and sixteen land in the
    /// register, so a bounds check reading [`Access::width`] and a machine
    /// sizing the destination read two different numbers off one declaration.
    /// The sign is per lane, and the signed spelling and the unsigned one are
    /// two instructions at every one of the three widths.
    #[test]
    fn a_widening_vector_load_reads_eight_bytes_and_defines_sixteen() {
        for (opcode, lane_bytes, lane_register_bytes, lanes, signed) in [
            (Opcode::VLoad8x8SZ, 1, 2, 8, true),
            (Opcode::VLoad8x8UZ, 1, 2, 8, false),
            (Opcode::VLoad16x4LeSZ, 2, 4, 4, true),
            (Opcode::VLoad16x4LeUZ, 2, 4, 4, false),
            (Opcode::VLoad32x2LeSZ, 4, 8, 2, true),
            (Opcode::VLoad32x2LeUZ, 4, 8, 2, false),
        ] {
            let shape = access(opcode).expect("a widening load accesses");

            assert_eq!(shape.direction, Direction::Read);
            assert_eq!(shape.family, AddressFamily::Zero);
            assert_eq!(shape.address_bytes, 4);
            assert_eq!(shape.width, Span::Eight);
            assert_eq!(
                shape.value,
                Value::Vector {
                    lane_bytes,
                    lane_register_bytes,
                    lanes,
                    signed,
                }
            );
            assert_eq!(
                u32::from(lane_register_bytes) * u32::from(lanes),
                16,
                "{opcode:?} defines a register that is not one vector"
            );
        }
    }

    /// The whole-vector moves are declared at each of the three families.
    ///
    /// Six rows, two directions and three ways of forming an address, and the
    /// guarded pair is what separates a machine that bounds-checks for itself
    /// from one that is handed the bound. Every one of them moves sixteen
    /// bytes of one-byte lanes, which is the identity case of the lane shape.
    #[test]
    fn the_whole_vector_moves_are_declared_at_all_three_families() {
        for (opcode, direction, family) in [
            (Opcode::VLoad128O32, Direction::Read, AddressFamily::Offset),
            (
                Opcode::Vstore128LeO32,
                Direction::Write,
                AddressFamily::Offset,
            ),
            (Opcode::VLoad128Z, Direction::Read, AddressFamily::Zero),
            (Opcode::Vstore128LeZ, Direction::Write, AddressFamily::Zero),
            (Opcode::VLoad128G32, Direction::Read, AddressFamily::Guarded),
            (
                Opcode::Vstore128LeG32,
                Direction::Write,
                AddressFamily::Guarded,
            ),
        ] {
            let shape = access(opcode).expect("a vector move accesses");

            assert_eq!(shape.direction, direction);
            assert_eq!(shape.family, family);
            assert_eq!(shape.address_bytes, 4);
            assert_eq!(shape.width, Span::Sixteen);
            assert!(shape.whole);
            assert_eq!(
                shape.value,
                Value::Vector {
                    lane_bytes: 1,
                    lane_register_bytes: 1,
                    lanes: 16,
                    signed: false,
                }
            );
        }
    }

    /// A guarded word's three registers survive a round trip.
    ///
    /// The whole point of the type is that a register packed into an
    /// immediate can be recovered and put back, so a value that does not
    /// survive both directions is a register a rewrite would corrupt. Every
    /// number the file can name is walked, in all three fields at once, so a
    /// shift that overlapped its neighbour shows up as a field holding some
    /// other field's register.
    #[test]
    fn a_guarded_word_round_trips_every_register_it_can_name() {
        let mut walked = 0_usize;
        for number in 0..=GUARDED_REGISTER_MASK {
            let Ok(number) = u8::try_from(number) else {
                continue;
            };
            let (Some(address), Some(base), Some(bound)) = (
                Register::named(number),
                Register::named(GUARDED_REGISTER_MASK_U8 - number),
                Register::named(number / 2),
            ) else {
                continue;
            };
            let named = GuardedRegisters {
                address,
                base,
                bound,
            };
            let word = named.into_word(u16::MAX).expect("a register fits");

            walked += 1;
            assert_eq!(GuardedRegisters::from_word(word), Some(named));
        }

        assert_eq!(
            walked,
            Register::WIDTH,
            "the walk did not reach every register the field can name",
        );
    }

    /// The low half of a guarded word is left to the opcode's own family.
    ///
    /// `G32` spells one sixteen-bit displacement there and `G32Bne` spells
    /// two eight-bit ones, and this type carries neither reading: it takes
    /// the half assembled and hands it back untouched. If it did interpret
    /// them it would have to tell the families apart, which is the ordinal
    /// arithmetic the registry exists to remove.
    #[test]
    fn the_low_half_crosses_this_type_untouched() {
        let named = GuardedRegisters {
            address: Register::R1,
            base: Register::R2,
            bound: Register::R3,
        };
        for low in [0, 1, 0x00ff, 0xff00, u16::MAX] {
            let word = named.into_word(low).expect("a register fits");

            assert_eq!(guarded_immediate(word), low);
            assert_eq!(GuardedRegisters::from_word(word), Some(named));
        }
    }

    /// No register this type can hold is one the word cannot spell.
    ///
    /// The refusal a number outside the file used to be caught by is gone
    /// from run time because the file is named: there is no thirty-second
    /// register to build one out of, so the case cannot be written any more
    /// and this walks the whole file to say that nothing inside it is
    /// refused. The denominator is [`Register::WIDTH`], which is the file's
    /// own size and not a number written here, and a name added past what the
    /// guarded word can spell turns this red by refusing.
    #[test]
    fn no_register_the_file_names_is_refused_by_the_word() {
        let mut walked = 0_usize;
        for number in 0..=u8::MAX {
            let Some(register) = Register::named(number) else {
                continue;
            };
            let named = GuardedRegisters {
                address: register,
                base: register,
                bound: register,
            };

            walked += 1;
            assert!(
                named.into_word(0).is_some(),
                "the guarded word cannot spell {register:?}",
            );
        }

        assert_eq!(
            walked,
            Register::WIDTH,
            "the walk did not reach every register the file names",
        );
    }

    /// Every guarded row names three registers beside its value.
    ///
    /// The count and the banks are separate statements and this holds them
    /// together at the one family where the registers are not operand bytes.
    #[test]
    fn every_guarded_access_names_the_registers_its_word_packs() {
        let mut guarded = 0;
        for tag in 0..=u16::MAX {
            let Some(opcode) = Opcode::from_tag(tag) else {
                continue;
            };
            let Some(shape) = access(opcode) else {
                continue;
            };
            if !matches!(shape.family, AddressFamily::Guarded) {
                continue;
            }
            guarded += 1;

            assert_eq!(opcode.banks().named(), 1 + GUARDED_REGISTERS);
        }

        assert_eq!(guarded, 39);
    }

    /// A plain load and a plain store carry no atomic operation.
    #[test]
    fn a_plain_access_is_not_an_atomic_one() {
        for opcode in [Opcode::XLoad32LeO32, Opcode::XStore64LeZ] {
            assert_eq!(access(opcode).expect("an access").atomic, None);
        }
    }

    /// The four counted-run rows are the four the registry declares, and each
    /// says its own overlap promise.
    ///
    /// The promise is the whole of what separates `MemoryCopy` from
    /// `MemoryMove`: they carry one operand schema and one bank list, so a
    /// reader that lost this column could not tell them apart at all.
    #[test]
    fn every_counted_run_row_states_its_own_overlap() {
        for (opcode, disjoint) in [
            (Opcode::MemoryCopy, Some(true)),
            (Opcode::MemoryMove, Some(false)),
            (Opcode::MemorySet, None),
            (Opcode::MemoryCompare, Some(false)),
        ] {
            let run = run(opcode).expect("a counted run");
            assert_eq!(run.extent, RunExtent::Counted);
            assert_eq!(run.disjoint, disjoint);
        }
    }

    #[test]
    fn fixed_copies_state_their_complete_memory_contract() {
        for (opcode, tag, extent) in [
            (Opcode::MemoryCopy8, 5124, Span::Eight),
            (Opcode::MemoryCopy64, 5125, Span::SixtyFour),
        ] {
            assert_eq!(opcode.tag(), tag);
            assert_eq!(Opcode::from_tag(tag), Some(opcode));
            assert_eq!(opcode.operand_layout(), OperandLayout::TwoRegisters);
            assert_eq!(opcode.immediate(), None);
            assert_eq!(opcode.banks().named(), 2);
            assert_eq!(opcode.banks().slots()[0], Some(Bank::Integer));
            assert_eq!(opcode.banks().slots()[1], Some(Bank::Integer));
            assert_eq!(access(opcode), None);

            let run = run(opcode).expect("a fixed copy run");
            assert_eq!(run.extent, RunExtent::Fixed(extent));
            assert_eq!(run.destination, Some(Direction::Write));
            assert_eq!(run.source, Some(Direction::Read));
            assert_eq!(run.disjoint, Some(true));
            assert_eq!(run.fill, None);
        }
    }

    /// A row that names a width answers no counted run, and the other way
    /// round, because the registry's memory column holds one or the other.
    #[test]
    fn a_row_answers_one_reading_of_the_memory_column() {
        for opcode in [Opcode::MemoryCopy, Opcode::MemoryCompare] {
            assert_eq!(access(opcode), None);
        }
        for opcode in [Opcode::XLoad32LeO32, Opcode::XStore64LeZ] {
            assert_eq!(run(opcode), None);
        }
    }

    /// No vector row declares a geometry no register has.
    ///
    /// The judge for the silence [`Packing`] closed. `width` and `lane` were
    /// two adjacent [`Span`] arguments, so a row written the wrong way round
    /// compiled: sixteen bytes of one-byte lanes is sixteen lanes, and one
    /// byte of sixteen-byte lanes is **zero**. Nothing looked, because the
    /// only checks over vector geometry named three rows out of eighteen.
    ///
    /// This walks every one of them and holds three things the swap breaks:
    /// a lane fits inside the access, the lanes divide it exactly, and there
    /// is at least one. The field names make the swap unspellable now; this
    /// makes it unrepresentable as well, so a row that reaches the same
    /// geometry by some other route is caught too.
    #[test]
    fn no_vector_row_declares_a_geometry_no_register_has() {
        let mut walked = 0;
        for opcode in (0..=u16::MAX).filter_map(Opcode::from_tag) {
            let Some(shape) = access(opcode) else {
                continue;
            };
            let Value::Vector {
                lane_bytes, lanes, ..
            } = shape.value
            else {
                continue;
            };
            walked += 1;

            assert!(
                lane_bytes <= shape.width.bytes(),
                "{opcode:?} names a lane wider than the access holding it",
            );
            assert!(lanes >= 1, "{opcode:?} names no lane at all");
            assert_eq!(
                u32::from(lane_bytes) * u32::from(lanes),
                u32::from(shape.width.bytes()),
                "{opcode:?} names lanes that do not fill what it touches",
            );
        }

        assert_eq!(
            walked, 18,
            "the registry holds a different count of vector accesses, so \
             this walk no longer covers what it claims to",
        );
    }

    /// Exactly the rows that fill say how much of the register they read.
    ///
    /// The column [`crate::executable::OperandLayout::CountedFill`] could not
    /// carry. Splitting the schema named the slot `fill` rather than an
    /// address, and a slot's *role* is not its width: the `u8` in
    /// `fill: u8 = (register 1)` is the width of a register number.
    ///
    /// It is the one thing separating `llvm.memset`, whose fill is an `i8`,
    /// from libc `memset`, whose fill is an `int`. Held both ways round so a
    /// copy that grew a fill width, or a fill that lost one, is named here.
    #[test]
    fn exactly_the_rows_that_fill_state_the_width_they_read_it_at() {
        let filling: Vec<Opcode> = (0..=u16::MAX)
            .filter_map(Opcode::from_tag)
            .filter(|opcode| {
                run(*opcode).is_some_and(|shape| shape.fill.is_some())
            })
            .collect();

        assert_eq!(filling, [Opcode::MemorySet]);
        assert_eq!(
            run(Opcode::MemorySet).and_then(|shape| shape.fill),
            Some(Span::One),
            "a fill read wider than one byte carries the upper bits of \
             whatever register the value arrived in into guest memory",
        );
        for opcode in [
            Opcode::MemoryCopy,
            Opcode::MemoryMove,
            Opcode::MemoryCompare,
        ] {
            assert_eq!(
                run(opcode).and_then(|shape| shape.fill),
                None,
                "{opcode:?} states a fill width and fills nothing",
            );
        }
    }

    /// The scalar spans and the vector spans are not two sets, they overlap.
    ///
    /// The value behind [`Span::fits_register`] being a question rather than
    /// a second type. It was asked whether [`Span`] should split into a
    /// scalar name of four and a vector name of four, so a call written for
    /// scalar accesses would be total on its own domain. The registry answers
    /// no: `Eight` is carried by rows of both kinds, so the two sets share a
    /// member and a split would give one width two spellings.
    ///
    /// Walked over the registry and counted, because the claim is about how
    /// many rows sit on the shared member and not about whether one does. A
    /// change that moved every eight-byte vector row to some other span would
    /// make the split honest, and this is where that would be noticed.
    #[test]
    fn one_span_is_carried_by_scalar_rows_and_vector_rows_alike() {
        let mut shared = 0;
        let mut scalar = 0;
        let mut vector = 0;
        for opcode in (0..=u16::MAX).filter_map(Opcode::from_tag) {
            let Some(shape) = access(opcode) else {
                continue;
            };
            let packed = matches!(shape.value, Value::Vector { .. });
            let held = crate::width::fits_register(shape.width);
            match (held, packed) {
                (true, false) => scalar += 1,
                (false, true) => vector += 1,
                (true, true) => shared += 1,
                (false, false) => {
                    panic!("{opcode:?} is a scalar wider than a register")
                }
            }
        }

        assert_eq!(
            (scalar, shared, vector),
            (210, 6, 12),
            "the scalar and vector spans do not overlap the way the registry \
             declares, so the case against splitting `Span` has changed",
        );
        assert!(crate::width::fits_register(Span::Eight));
        assert!(crate::width::fits_register(Span::One));
        assert!(!crate::width::fits_register(Span::Sixteen));
    }
}
