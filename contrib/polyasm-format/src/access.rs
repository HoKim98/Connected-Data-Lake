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
    /// Total, because the mask leaves five bits and every five-bit value is a
    /// register number this file can hold. Nothing here can fail, so nothing
    /// here answers a failure: a `Result` would make every caller carry a
    /// case the masking excludes.
    #[inline]
    pub const fn from_word(word: u32) -> Self {
        Self {
            address: field(word, GUARDED_ADDRESS_SHIFT),
            base: field(word, GUARDED_BASE_SHIFT),
            bound: field(word, GUARDED_BOUND_SHIFT),
        }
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
    pub width: u8,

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

/// Reads one register field out of a guarded address word.
///
/// The mask leaves five bits, so the narrowing cannot lose anything and the
/// second arm is unreachable. It answers register zero rather than refusing,
/// because a refusal the mask excludes is a failure this crate
/// would be inventing and every caller would then have to carry.
const fn field(word: u32, shift: u32) -> Register {
    match u8::try_from((word >> shift) & GUARDED_REGISTER_MASK) {
        Ok(number) => Register::new(number),
        Err(_) => Register::new(0),
    }
}

/// Widens one register number if the guarded word's field can hold it.
const fn numbered(register: Register) -> Option<u32> {
    let number = match u32::try_from(register.number()) {
        Ok(number) => number,
        Err(_) => return None,
    };
    if number > GUARDED_REGISTER_MASK {
        return None;
    }
    Some(number)
}

/// Answers the byte order an access of one width names, or `None` for one
/// byte.
///
/// A single byte has no order to name, and answering `Little` for it would be
/// a fact nothing established. Written once because every constructor below
/// answers it the same way, and a registry row therefore never states it for
/// a byte-wide access.
const fn byte_order(width: u8, order: ByteOrder) -> Option<ByteOrder> {
    if width == 1 { None } else { Some(order) }
}

/// Declares one integer access, for a row of the opcode registry.
///
/// The four constructors below are what a registry row says its answer with.
/// They take the facts a row differs in and derive the two that never differ:
/// a one-byte access names no byte order, and a load fills the register it
/// answers exactly when it is at least [`WHOLE_REGISTER_BYTES`] wide, which
/// is the same rule for an integer, a float and a vector alike.
pub const fn integer(
    direction: Direction,
    family: AddressFamily,
    address_bytes: u8,
    width: u8,
    signed: bool,
    order: ByteOrder,
) -> Access {
    Access {
        address_bytes,
        atomic: None,
        direction,
        family,
        order: byte_order(width, order),
        value: Value::Integer { signed },
        whole: width >= WHOLE_REGISTER_BYTES,
        width,
    }
}

/// Declares one floating-point access, for a row of the opcode registry.
pub const fn float(
    direction: Direction,
    family: AddressFamily,
    address_bytes: u8,
    width: u8,
    order: ByteOrder,
) -> Access {
    Access {
        address_bytes,
        atomic: None,
        direction,
        family,
        order: byte_order(width, order),
        value: Value::Float,
        whole: width >= WHOLE_REGISTER_BYTES,
        width,
    }
}

/// Declares one vector access, for a row of the opcode registry.
///
/// The memory width is `lane_bytes * lanes`, and no number the row
/// states, so a row cannot declare a width that disagrees with the lanes it
/// also declares. The multiplication is const, so a row whose lanes overflow
/// a byte stops the build rather than wrapping.
pub const fn vector(
    direction: Direction,
    family: AddressFamily,
    address_bytes: u8,
    lane_bytes: u8,
    lane_register_bytes: u8,
    lanes: u8,
    signed: bool,
) -> Access {
    let width = lane_bytes * lanes;
    Access {
        address_bytes,
        atomic: None,
        direction,
        family,
        order: byte_order(lane_bytes, ByteOrder::Little),
        value: Value::Vector {
            lane_bytes,
            lane_register_bytes,
            lanes,
            signed,
        },
        whole: width >= WHOLE_REGISTER_BYTES,
        width,
    }
}

/// Declares one atomic access, for a row of the opcode registry.
///
/// An atomic forms its address the one way the encoding allows (a base register
/// and a signed thirty-two-bit displacement), so a row states the operation,
/// the direction and the width and nothing else.
pub const fn atomic(
    operation: AtomicOperation,
    direction: Direction,
    width: u8,
    order: ByteOrder,
) -> Access {
    Access {
        address_bytes: ATOMIC_ADDRESS_BYTES,
        atomic: Some(operation),
        direction,
        family: AddressFamily::Offset,
        order: byte_order(width, order),
        value: Value::Integer { signed: false },
        whole: width >= WHOLE_REGISTER_BYTES,
        width,
    }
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
#[inline]
pub const fn access(opcode: Opcode) -> Option<Access> {
    opcode.access()
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;
    use crate::executable::{AtomicOperation, ByteOrder, OperandLayout};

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
            assert!(matches!(shape.width, 1 | 2 | 4 | 8));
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
        assert_eq!(both.width, 4);
    }

    /// The spelling order is ascending width, little before big, and a table
    /// built alphabetically instead would pair these two the other way round.
    #[test]
    fn the_spelling_order_is_by_width_and_not_by_name() {
        let narrow = access(Opcode::AtomicLoadI16Little).expect("two bytes");
        let wide = access(Opcode::AtomicLoadI64Big).expect("eight bytes");

        assert_eq!(narrow.width, 2);
        assert_eq!(wide.width, 8);
        assert!(
            Opcode::AtomicLoadI16Little.tag() < Opcode::AtomicLoadI16Big.tag()
        );
    }

    /// Pins exactly how many opcodes answer, and in which shape.
    ///
    /// This is what makes "the classification now answers more" a checkable
    /// statement a test reads. A consumer that admits only the plain
    /// unguarded four-byte families sees the same twenty spellings it saw
    /// before the atomics are classified, and the number that changed is the
    /// one nobody is reading.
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

        assert_eq!(plain, 101);
        assert_eq!(atomics, 98);
        assert_eq!(unguarded_narrow_plain, 20);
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
                OperandLayout::AddressOffset | OperandLayout::AddressGuarded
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

    /// A byte-vector move is the identity case of the widening shape.
    ///
    /// `lane_register_bytes` equal to `lane_bytes` means nothing widens, and
    /// `lane_bytes * lanes` is the memory width. If the lane shape are the
    /// wrong model for these, this is where it would show: the number a
    /// bounds check reads would stop matching the register the move fills.
    #[test]
    fn a_byte_vector_move_widens_nothing_and_its_lanes_are_its_width() {
        for (opcode, bytes) in [
            (Opcode::VectorLoadX128, 16),
            (Opcode::VectorLoadX256, 32),
            (Opcode::VectorLoadX512, 64),
        ] {
            let shape = access(opcode).expect("a vector move accesses");

            assert_eq!(shape.width, bytes);
            assert_eq!(
                shape.value,
                Value::Vector {
                    lane_bytes: 1,
                    lane_register_bytes: 1,
                    lanes: bytes,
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
            assert_eq!(shape.width, 8);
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
            assert_eq!(shape.width, 16);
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
        for number in 0..=GUARDED_REGISTER_MASK {
            let Ok(register) = u8::try_from(number) else {
                continue;
            };
            let named = GuardedRegisters {
                address: Register::new(register),
                base: Register::new(GUARDED_REGISTER_MASK_U8 - register),
                bound: Register::new(register / 2),
            };
            let word = named.into_word(u16::MAX).expect("a register fits");

            assert_eq!(GuardedRegisters::from_word(word), named);
        }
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
            address: Register::new(1),
            base: Register::new(2),
            bound: Register::new(3),
        };
        for low in [0, 1, 0x00ff, 0xff00, u16::MAX] {
            let word = named.into_word(low).expect("a register fits");

            assert_eq!(guarded_immediate(word), low);
            assert_eq!(GuardedRegisters::from_word(word), named);
        }
    }

    /// A register the file cannot name is refused rather than truncated.
    #[test]
    fn a_register_outside_the_file_is_refused() {
        let named = GuardedRegisters {
            address: Register::new(GUARDED_REGISTER_MASK_U8 + 1),
            base: Register::new(0),
            bound: Register::new(0),
        };

        assert_eq!(named.into_word(0), None);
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

        assert_eq!(guarded, 36);
    }

    /// A plain load and a plain store carry no atomic operation.
    #[test]
    fn a_plain_access_is_not_an_atomic_one() {
        for opcode in [Opcode::XLoad32LeO32, Opcode::XStore64LeZ] {
            assert_eq!(access(opcode).expect("an access").atomic, None);
        }
    }
}
