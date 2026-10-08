//! What one memory opcode touches, read off the instruction registry.
//!
//! Which opcodes read the guest's linear memory, how wide each one is, how
//! wide the address it forms is, in what byte order, and what kind of value
//! crosses are facts about the instruction set. **They are declared on the
//! opcode itself**, in `opcode.rs`, beside the tag and the operand schema.
//! This module owns the vocabulary those declarations are written in and the
//! one accessor that reads them back.
//!
//! **Only the registry knows the whole set**, so the registry answers for all
//! of it: an opcode that touches no memory says so because its row says so.
//! A schema reading over [`OperandLayout`] leaves the question open, because a
//! schema serves loads and constants alike.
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
    /// registry exists to remove. A machine whose addressing reaches a
    /// narrower set of shifts stops on the row, the way one with no atomic of
    /// some width stops on that.
    Indexed,
}

/// The three registers a guarded address packs into its operand word.
///
/// A guarded access carries one register byte (the value), and a `u32`. Three
/// more registers ride inside that word: the address, the heap base and the
/// bound.
///
/// **They are unpacked here and promoted into a step's register slots.**
/// Register allocation, step replacement and a plugin renumbering registers
/// all walk the slots, so every register a step reads stands in a slot. The
/// packing belongs to the encoding and ends at the decode boundary, the same
/// rule that turns a reserved wire spelling into an `Option` the moment it is
/// read.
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
    /// agree and the `None` is the same one [`Self::into_word`] answers from
    /// the other side — held there instead of in a fallback register nobody
    /// wrote.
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
    /// A register outside the file answers `None`, because a number above
    /// the mask would otherwise be truncated into some other register and the
    /// word would encode an access nobody wrote.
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
    /// width stops on the record instead of spelling it as a plain access of
    /// the same [`Access::width`] and [`Access::family`], which it otherwise
    /// looks exactly like.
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
    /// the same direction, and this field parts them.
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
/// machine answers one method per row whose parameters carry exactly that.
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
    /// Both compile and both run, so every machine reads the width here.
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
/// The mask leaves five bits, so the narrowing keeps every bit and
/// [`Register`] names every value it leaves. Each `None` belongs to its
/// source: one is the narrowing's and the other is the register file's own
/// answer to a number it leaves unnamed, so every slot a rewrite trusts holds
/// a name the word carries.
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
/// widening itself always succeeds and the one `None` here is a number wider
/// than the five-bit field.
const fn numbered(register: Register) -> Option<u32> {
    let number = u32::from(register.number());
    if number > GUARDED_REGISTER_MASK {
        return None;
    }
    Some(number)
}

/// How many bytes of guest memory one access touches.
///
/// A closed name instead of a number, because the set is closed: the
/// registry's two hundred and six accessing rows touch one, two, four, eight,
/// sixteen, thirty-two or sixty-four bytes and nothing else. The addressing
/// this format carries forms exactly these seven, so every call over a span
/// stays total.
///
/// The variants are named for the count and not numbered, because a
/// discriminant is a second statement of the same thing and
/// [`Span::bytes`] is the one that answers.
///
/// # Why this stays one name of seven
///
/// A scalar name of four beside a vector name of four would give one width
/// two spellings, and the registry keeps one name because of a count: **fifty
/// scalar rows and six vector rows both carry `Eight`.** The two sets share a
/// member, so one name keeps `width == Eight` a single comparison for every
/// consumer holding an access, whichever half it came from.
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
    /// states one geometry: the width every reader of an access wants, and
    /// the count that follows from it.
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
/// say it touches memory, and "this row said nothing" stays the whole answer
/// -- which is the one property this module exists to hold.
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
/// Every reader of an access wants the width, and it is the width that is a
/// [`Span`], so the row states it and the count comes out.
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
/// A delegation, because the answer is declared on the opcode itself: the
/// registry is the one place that knows the whole set.
///
/// `None` is the ordinary answer for every arithmetic, transfer and control
/// opcode, so this is an `Option`: an opcode that
/// touches no memory is an ordinary answer everywhere that asks.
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
