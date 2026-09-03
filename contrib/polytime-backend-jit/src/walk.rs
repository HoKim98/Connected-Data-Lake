//! What one record's surviving steps are directed as.
//!
//! This is the whole of what a hardware-neutral backend does with a body: it
//! reads the steps [`crate::analysis`] left, asks the check what each
//! site may do, and issues one directive per step. It never spells an
//! instruction and never sees one.
//!
//! Counting and directing are the same walk. [`Counting`] is a machine that
//! writes nothing and adds one, so what [`crate::JitBackend::extent`] answers
//! is what [`crate::JitBackend::reach`] will do, with no guess kept in
//! step with it by hand.

extern crate alloc;

use alloc::vec::Vec;

use crate::analysis::{
    Bodies, passes,
    steps::{Body, Step},
};
use ::polyasm_format::{
    access::Direction,
    bank::{Bank, Banks},
    executable::{Opcode, OperandLayout, REGISTER_SET_WIDTH},
    ir::{Attributes, Program},
};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Instructions},
    environment::Environment,
    machine::{Emitter, Machine, Promoted},
    placement::{Demands, Needs, Placed},
    plugin::{Guard, Refusal},
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{
        Primitive, ShortPrimitive, SignedPrimitive, U64Primitive,
        UnsignedPrimitive,
    },
};

use crate::{
    consts::{
        ARGUMENT_WINDOW, MATERIALISED_CONSTANT, NO_FRAME_BYTES, RESIDENT_BANK,
        SAVES_NOTHING, VECTOR_OPERANDS,
    },
    options::JitOptions,
};

/// What one surviving step is directed as.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Nothing: the step is folded into the one beside it.
    Folded,
    /// The frame opens by this many bytes, preserving this register set.
    ///
    /// The second field is a bit set over PolyASM's callee-saved bank, bit
    /// `n` naming guest register `16 + n`. It is carried to the machine
    /// rather than expanded here: preserving a register means storing it in
    /// the frame, only the machine knows where its frame is, and a walk that
    /// expanded it would have to write a register the step never names.
    FrameOpen(u32, u32),
    /// The frame closes by this many bytes, restoring this register set.
    FrameClose(u32, u32),
    /// The frame pointer goes into a register.
    FramePointer,
    /// A constant goes into a register.
    Constant,
    /// A register goes into another.
    Move,
    /// One of two registers goes into a third, chosen by a fourth.
    ///
    /// One directive and not an expansion into a branch, because a branch
    /// needs a name for the join and [`Emitter::emit_label`] names a directed
    /// step: there is no way to name a point inside the run of instructions
    /// one step becomes. A machine with no conditional move refuses it, which
    /// is the honest answer where the alternative is a transfer that is wrong
    /// about what the machine holds.
    Select,
    /// One operand answers another register.
    Unary,
    /// Two operands answer a register.
    Binary,
    /// One operand and a constant answer a register, folded into one step.
    BinaryConstant,
    /// The constant is placed and then two operands answer a register.
    ///
    /// This is what a machine that folds no immediate gets. The constant goes
    /// into the register the step writes, which is the only one a walk may
    /// touch without a liveness of its own, so a step that reads the register
    /// it writes cannot be spelled this way at all.
    BinaryMaterialised(Opcode),
    /// The linear memory is read.
    Load,
    /// The linear memory is written.
    Store,
    /// The next fetch is named unconditionally.
    Jump,
    /// An index names which of a table's arms the next fetch is.
    ///
    /// The number is how many arms the table carries, which is also how many
    /// directives the table becomes: one equality branch per arm but the
    /// last, and an unconditional transfer to that last arm. The last arm is
    /// the default because that is what the format says an index outside the
    /// table reaches, so the arm that ends the chain needs no test.
    Table(u32),
    /// Two operands answer a product, and a third is added to it.
    ///
    /// The two opcodes are the register-operand multiply and add this widens
    /// into, because no machine is asked for a fused step it may not have:
    /// what a walk hands over is the pair every machine answers, and
    /// one that has a single instruction for both is free to fold them back.
    MultiplyAdd(Opcode, Opcode),
    /// Two operands answer a product, added into the register written.
    ///
    /// What [`Self::MultiplyAdd`] becomes where the step writes the very
    /// register it accumulates. The pair cannot be spelled there: the
    /// multiply lands on the addend before the add reads it, and a walk has
    /// no spare guest register to move the product through. The whole step
    /// goes to the machine as one directive, which answers it out of a
    /// register it reserved for itself.
    MultiplyAccumulate,
    /// Two operands answer a product that fills two registers.
    ///
    /// One directive and not a multiply beside a high multiply, because the
    /// two halves are one instruction's answer wherever the silicon has one
    /// and the pair would compute the product twice.
    MultiplyWide,
    /// Two operands twice as wide as a register answer a third.
    ///
    /// One directive and not a sum beside a carry step, because the carry out
    /// of the low half is a flag on most silicon and a register on the rest,
    /// and a walk spelling the pair would have to name somewhere to keep it
    /// that no format field holds. It is the shape [`Self::MultiplyWide`] is,
    /// read from the other end: there the answer fills two registers, here
    /// both operands do as well.
    AddWide,
    /// Every write before this one is finished before any write after it.
    ///
    /// Named apart from [`Self::Atomic`] because it is the one atomic step
    /// that reaches no memory: it carries no base, no displacement and no
    /// operand, so the three registers the directive takes are all zero and
    /// none of them is read.
    Fence,
    /// One indivisible access of the guest's memory.
    ///
    /// The address is a base register and a signed displacement, and both
    /// halves go to the machine, so a machine that spells no such step
    /// refuses it for its own reach and not for the directive's.
    Atomic,
    /// Two whole vectors answer a third.
    ///
    /// Read off the registry and not off a list here: a step whose three
    /// named slots are all the vector file is a vector step whatever it
    /// computes, and which of them a machine has an instruction for is that
    /// machine's answer to give.
    Vector,
    /// Two whole vectors answer a third, lane by lane, as a constant names.
    ///
    /// Apart from [`Self::Vector`] because the constant is what the step does
    /// and no vector directive carries one. It is read out of the mask arena
    /// beside the step, the way a jump table's arms are, because a wide
    /// immediate is the one operand a step cannot hold by value.
    Shuffle,
    /// A comparison names the next fetch.
    Branch,
    /// Another record is entered, after the registers it names are placed.
    ///
    /// The number is how many registers the call carries, which the operand
    /// schema answers: PolyASM's plain `Call` names none because its caller
    /// already placed them, and `Call1` through `Call4` name one to four and
    /// *are* the moves as well as the entry. Directing all five as one shape
    /// that dropped the registers entered every callee with whatever its
    /// argument registers last held.
    Call(u8),
    /// Whatever record a register names is entered.
    CallIndirect,
    /// A host operation is entered.
    HostCall,
    /// The body answers its caller.
    Return,
    /// The body refuses to go on.
    Trap,
    /// The check would not admit this site, so it becomes a refusal.
    Refused,
}

impl Shape {
    /// Answers how many directives this shape is.
    #[inline]
    pub const fn directives(&self) -> u32 {
        match self {
            Self::Folded => 0,
            Self::BinaryMaterialised(_) | Self::MultiplyAdd(_, _) => 2,
            Self::Table(arms) => *arms,
            _ => 1,
        }
    }
}

/// Answers the register-operand form one immediate-carrying step has.
const fn widened(opcode: Opcode) -> Option<Opcode> {
    Some(match opcode {
        Opcode::Xadd32U8 | Opcode::Xadd32U32 => Opcode::Xadd32,
        Opcode::Xadd64U8 | Opcode::Xadd64U32 => Opcode::Xadd64,
        Opcode::Xsub32U8 | Opcode::Xsub32U32 => Opcode::Xsub32,
        Opcode::Xsub64U8 | Opcode::Xsub64U32 => Opcode::Xsub64,
        Opcode::Xband32S8 | Opcode::Xband32S32 => Opcode::XBand32,
        Opcode::Xband64S8 | Opcode::Xband64S32 => Opcode::XBand64,
        Opcode::Xbor32S8 | Opcode::Xbor32S32 => Opcode::XBor32,
        Opcode::Xbor64S8 | Opcode::Xbor64S32 => Opcode::XBor64,
        Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => Opcode::XBxor32,
        Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => Opcode::XBxor64,
        Opcode::Xmul32S8 | Opcode::Xmul32S32 => Opcode::XMul32,
        Opcode::Xmul64S8 | Opcode::Xmul64S32 => Opcode::XMul64,
        Opcode::Xshl32U6 => Opcode::Xshl32,
        Opcode::Xshr32SU6 => Opcode::Xshr32S,
        Opcode::Xshr32UU6 => Opcode::Xshr32U,
        Opcode::Xshl64U6 => Opcode::Xshl64,
        Opcode::Xshr64SU6 => Opcode::Xshr64S,
        Opcode::Xshr64UU6 => Opcode::Xshr64U,
        _ => return None,
    })
}

/// Answers whether one step combines its left operand with a constant.
const fn combines_constant(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Xadd32U8
            | Opcode::Xadd32U32
            | Opcode::Xadd64U8
            | Opcode::Xadd64U32
            | Opcode::Xsub32U8
            | Opcode::Xsub32U32
            | Opcode::Xsub64U8
            | Opcode::Xsub64U32
            | Opcode::Xband32S8
            | Opcode::Xband32S32
            | Opcode::Xband64S8
            | Opcode::Xband64S32
            | Opcode::Xbor32S8
            | Opcode::Xbor32S32
            | Opcode::Xbor64S8
            | Opcode::Xbor64S32
            | Opcode::Xbxor32S8
            | Opcode::Xbxor32S32
            | Opcode::Xbxor64S8
            | Opcode::Xbxor64S32
            | Opcode::Xmul32S8
            | Opcode::Xmul32S32
            | Opcode::Xmul64S8
            | Opcode::Xmul64S32
            | Opcode::Xshl32U6
            | Opcode::Xshr32SU6
            | Opcode::Xshr32UU6
            | Opcode::Xshl64U6
            | Opcode::Xshr64SU6
            | Opcode::Xshr64UU6
    )
}

/// Answers the constant one immediate-carrying step combines.
///
/// The schema does not carry the signedness: `Xadd64U32` and `Xband64S32`
/// are both `TwoRegistersU32` and both decode into the same unsigned field,
/// and only the opcode says whether the thirty-two bits in it mean a number
/// up to four thousand million or one that can be negative. Reading the
/// field and not the opcode turns every negative mask into a positive one,
/// so the opcodes are named here one at a time rather than the layout.
///
/// A `PackedU6` step carries no immediate field at all: its shift amount is
/// the third six-bit slot of the one packed operand word, which the decoder
/// leaves in the third register slot. Reading `immediate` for one of those
/// answers zero and turns every shift into a shift by nothing, so those
/// opcodes are named here too and read from where their amount really is.
///
/// Every other shape answers the step's own immediate, which is where the
/// decoder puts a one-byte operand whether it is signed or not. A reader that
/// looked in the auxiliary word for those answers zero, because nothing ever
/// wrote it, and every `U8` and `I8` step becomes a step by nothing.
///
/// Public because this is the one statement of where an arithmetic step's
/// constant lives, and it is read twice: once here, on the way to a machine,
/// and once by `polytime-backend-interpret`, on the way to being performed. A
/// second copy of it stood in the interpreter and disagreed with this one at
/// two shapes, which no round trip through the decoder could tell apart.
pub fn immediate_of(step: &Step) -> i64 {
    match step.opcode {
        Opcode::Xband32S32
        | Opcode::Xband64S32
        | Opcode::Xbor32S32
        | Opcode::Xbor64S32
        | Opcode::Xbxor32S32
        | Opcode::Xbxor64S32 => step.aux.to_signed().to_i64(),
        Opcode::Xmul32S32 | Opcode::Xmul64S32 => step.aux.to_signed().to_i64(),
        Opcode::Xadd32U32
        | Opcode::Xadd64U32
        | Opcode::Xsub32U32
        | Opcode::Xsub64U32 => step.aux.to_i64(),
        Opcode::Xshl32U6
        | Opcode::Xshr32SU6
        | Opcode::Xshr32UU6
        | Opcode::Xshl64U6
        | Opcode::Xshr64SU6
        | Opcode::Xshr64UU6 => i64::from(step.regs[2]),
        _ => step.immediate,
    }
}

/// Answers whether one branch's constant can be negative.
///
/// The schema names the width and the opcode names the sign, so this is the
/// half the schema cannot answer. Every `I8` and `I32` form is here; every
/// `U8` and `U32` one is not.
const fn branch_signed(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::BrIfXeq32I8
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
    )
}

/// Answers the constant one branch compares against.
///
/// The schema answers the width and nothing else: `BrIfXslt64I32` and
/// `BrIfXult64U32` are both `RegisterImmediate32Target` and both decode into
/// the same unsigned field. Reading the field and not the opcode turns every
/// comparison against a negative number into one against four thousand
/// million. A branch whose schema carries no constant compares against none.
fn branch_immediate_of(step: &Step) -> i64 {
    match step.opcode.operand_layout() {
        OperandLayout::RegisterImmediate8Target => {
            if branch_signed(step.opcode) {
                lowest_byte_of_word(step.aux).to_signed().to_i64()
            } else {
                step.aux.to_i64()
            }
        }
        OperandLayout::RegisterImmediate32Target => {
            if branch_signed(step.opcode) {
                step.aux.to_signed().to_i64()
            } else {
                step.aux.to_i64()
            }
        }
        _ => 0,
    }
}

/// The lowest byte of a 32-bit operand field.
///
/// A step whose schema is `RegisterImmediate8Target` stores its byte-wide
/// immediate in the same 32-bit auxiliary field the word-wide forms use, so
/// the other three bytes are dropped here where that is visible rather than
/// by a cast that never says it truncates.
#[inline]
const fn lowest_byte_of_word(value: u32) -> u8 {
    let [first, ..] = value.to_le_bytes();
    first
}

/// Answers the value one constant-placing step names.
///
/// `Xzero` and `Xone` carry theirs in the opcode and nowhere else (their schema
/// is one register and no immediate), so reading the immediate field answers
/// zero for both and turns every `Xone` into an `Xzero`.
///
/// The two float constants read different fields for the same reason every
/// other schema does: `FConst32` is `RegisterU32` and decodes into the
/// auxiliary word, while `FConst64` is `RegisterI64` and decodes into the
/// immediate. Reading the immediate for the narrow one answers zero, which is
/// a float the guest never named.
fn constant_of(step: &Step) -> u64 {
    match step.opcode {
        Opcode::Xzero => 0,
        Opcode::Xone => 1,
        Opcode::FConst32 => u64::from(step.aux),
        _ => step.immediate.to_unsigned(),
    }
}

/// Answers whether one step reads one register and writes another.
///
/// Widened for the same reason [`combines`] is: a count of set bits, a byte
/// order reversal and a float root are one-operand steps whatever the target
/// makes of them, and which of them a machine has an instruction for is that
/// machine's answer to give.
const fn writes_first(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Xmov
            | Opcode::Fmov
            | Opcode::Zext8
            | Opcode::Zext16
            | Opcode::Zext32
            | Opcode::Sext8
            | Opcode::Sext16
            | Opcode::Sext32
            | Opcode::XBnot32
            | Opcode::XBnot64
            | Opcode::Xneg32
            | Opcode::Xneg64
            | Opcode::XAbs32
            | Opcode::XAbs64
            | Opcode::Xclz32
            | Opcode::Xclz64
            | Opcode::Xctz32
            | Opcode::Xctz64
            | Opcode::Xpopcnt32
            | Opcode::Xpopcnt64
            | Opcode::Bswap32
            | Opcode::Bswap64
            | Opcode::Fabs32
            | Opcode::Fabs64
            | Opcode::Fneg32
            | Opcode::Fneg64
            | Opcode::Fceil32
            | Opcode::Fceil64
            | Opcode::Ffloor32
            | Opcode::Ffloor64
            | Opcode::Ftrunc32
            | Opcode::Ftrunc64
            | Opcode::Fnearest32
            | Opcode::Fnearest64
            | Opcode::Fsqrt32
            | Opcode::Fsqrt64
            | Opcode::F32FromF64
            | Opcode::F64FromF32
            | Opcode::F32FromX32S
            | Opcode::F32FromX32U
            | Opcode::F32FromX64S
            | Opcode::F32FromX64U
            | Opcode::F64FromX32S
            | Opcode::F64FromX32U
            | Opcode::F64FromX64S
            | Opcode::F64FromX64U
            | Opcode::X32FromF32S
            | Opcode::X32FromF32U
            | Opcode::X32FromF64S
            | Opcode::X32FromF64U
            | Opcode::X64FromF32S
            | Opcode::X64FromF32U
            | Opcode::X64FromF64S
            | Opcode::X64FromF64U
            | Opcode::X32FromF32SSat
            | Opcode::X32FromF32USat
            | Opcode::X32FromF64SSat
            | Opcode::X32FromF64USat
            | Opcode::X64FromF32SSat
            | Opcode::X64FromF32USat
            | Opcode::X64FromF64SSat
            | Opcode::X64FromF64USat
            | Opcode::BitcastIntFromFloat32
            | Opcode::BitcastIntFromFloat64
            | Opcode::BitcastFloatFromInt32
            | Opcode::BitcastFloatFromInt64
            | Opcode::VectorBitmask8X128
            | Opcode::VectorSplat8X128
            | Opcode::VectorSplat8X256
            | Opcode::VectorSplat8X512
    )
}

/// Answers whether one step reads two whole vectors and writes a third.
///
/// The registry answers it. A step that writes the vector file out of a vector
/// is one of these, and listing the opcodes here would be this crate's second
/// copy of a table `polyasm-format` keeps.
///
/// The third slot's file is deliberately not asked about. A packed shift
/// takes its amount from the integer file and is a vector step all the same,
/// and which file each slot names is read off the opcode by whatever answers
/// it: the tag is what says the bank, so a machine that read the count out of
/// the vector bank would be ignoring the registry rather than being misled by
/// this.
///
/// Refusing them stood here once, with the reason written down: this host's
/// narrowest packed shift moves sixteen-bit lanes, so spelling an eight-bit
/// lane shift with it carries each lane's bits into its neighbour. That is
/// still true of the shift *alone*, and it is why the machine spells the mask
/// that clears exactly those bits rather than the bare shift.
///
/// The schema is asked as well as the files. This shape hands a machine three
/// registers and nothing else, and a byte shuffle names three vectors *and* a
/// sixteen-byte mask, which is a value this directive has nowhere to carry;
/// that one is [`Shape::Shuffle`], and it is told apart by its operand schema
/// and never by its files.
fn vectorial(opcode: Opcode) -> bool {
    let banks = opcode.banks();
    matches!(opcode.operand_layout(), OperandLayout::ThreeRegisters)
        && banks.named() == VECTOR_OPERANDS
        && banks
            .slots()
            .iter()
            .take(VECTOR_OPERANDS - 1)
            .all(|slot| matches!(slot, Some(Bank::Vector)))
}

/// Answers whether one step reads two registers and writes a third.
///
/// This is a decision about the *shape* of a step and not about whether any
/// machine has an instruction for it. A backend is hardware-neutral, so a
/// multiply, a divide, a rotation and a float sum are directed here exactly
/// as an add is, and the machine that cannot spell one refuses it by name.
/// Leaving them out of this list would be a backend deciding what
/// silicon can do, which is the one thing it may not do.
const fn combines(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Xadd32
            | Opcode::Xadd64
            | Opcode::Xsub32
            | Opcode::Xsub64
            | Opcode::XMul32
            | Opcode::XMul64
            | Opcode::XMulHi64S
            | Opcode::XMulHi64U
            | Opcode::XDiv32S
            | Opcode::XDiv32U
            | Opcode::XDiv64S
            | Opcode::XDiv64U
            | Opcode::XRem32S
            | Opcode::XRem32U
            | Opcode::XRem64S
            | Opcode::XRem64U
            | Opcode::XBand32
            | Opcode::XBand64
            | Opcode::XBor32
            | Opcode::XBor64
            | Opcode::XBxor32
            | Opcode::XBxor64
            | Opcode::Xshl32
            | Opcode::Xshl64
            | Opcode::Xshr32S
            | Opcode::Xshr32U
            | Opcode::Xshr64S
            | Opcode::Xshr64U
            | Opcode::Xrotl32
            | Opcode::Xrotl64
            | Opcode::Xrotr32
            | Opcode::Xrotr64
            | Opcode::Xmin32S
            | Opcode::Xmin32U
            | Opcode::Xmin64S
            | Opcode::Xmin64U
            | Opcode::Xmax32S
            | Opcode::Xmax32U
            | Opcode::Xmax64S
            | Opcode::Xmax64U
            | Opcode::Xeq32
            | Opcode::Xeq64
            | Opcode::Xneq32
            | Opcode::Xneq64
            | Opcode::Xult32
            | Opcode::Xult64
            | Opcode::Xulteq32
            | Opcode::Xulteq64
            | Opcode::Xslt32
            | Opcode::Xslt64
            | Opcode::Xslteq32
            | Opcode::Xslteq64
            | Opcode::Fadd32
            | Opcode::Fadd64
            | Opcode::Fsub32
            | Opcode::Fsub64
            | Opcode::Fmul32
            | Opcode::Fmul64
            | Opcode::Fdiv32
            | Opcode::Fdiv64
            | Opcode::Fminimum32
            | Opcode::Fminimum64
            | Opcode::Fmaximum32
            | Opcode::Fmaximum64
            | Opcode::FCopySign32
            | Opcode::FCopySign64
            | Opcode::Feq32
            | Opcode::Feq64
            | Opcode::Fneq32
            | Opcode::Fneq64
            | Opcode::Flt32
            | Opcode::Flt64
            | Opcode::Flteq32
            | Opcode::Flteq64
    )
}

/// Answers whether one step places a constant in a register.
///
/// `Xpcadd` is one of these and not a transfer. What it names is an address in
/// the linked image (a record's entry or a datum, and which of the two is the
/// reader's question and not the decoder's), so the number is written down by
/// the time a walk sees it. Directing it as anything else
/// would make a walk resolve a relocation that is resolved.
const fn constant(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Xzero
            | Opcode::Xone
            | Opcode::Xconst8
            | Opcode::Xconst16
            | Opcode::Xconst32
            | Opcode::Xconst64
            | Opcode::Xpcadd
            | Opcode::FConst32
            | Opcode::FConst64
    )
}

/// Answers what every surviving step of one body is directed as.
///
/// Two frame steps beside one another are one directive: a push and the
/// reservation after it open the frame once, and a release and the pop after
/// it close it once. Folding them here is what keeps a machine from having to
/// guess whether a push it is given will be followed by a reservation.
pub fn plan<G>(
    bodies: &Bodies,
    body: &Body,
    options: &JitOptions,
    plugin: &G,
    capabilities: &Capabilities,
    plan: &mut Vec<(u32, Shape)>,
) -> Result<()>
where
    G: Guard + ?Sized,
{
    plan.clear();
    let Some(window) = bodies.steps().get(Bodies::range(body)) else {
        bail!(InvalidData, "a body names steps outside the arena")
    };
    let mut live: Vec<u32> = Vec::with_capacity(window.len());
    for (offset, _) in window.iter().enumerate().filter(|(_, step)| step.live) {
        let Some(index) = u32::try_from_usize(offset)
            .and_then(|at| body.first.checked_add(at))
        else {
            bail!(InvalidData, "a body reaches past the step numbering")
        };
        live.push(index);
    }
    for (position, index) in live.iter().enumerate() {
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a live step names nothing in the arena")
        };
        let next = live
            .get(position + 1)
            .and_then(|index| bodies.steps().get(index.to_usize()));
        let previous = position
            .checked_sub(1)
            .and_then(|at| live.get(at))
            .and_then(|index| bodies.steps().get(index.to_usize()));
        let shape = shape_of::<G>(
            step,
            previous,
            next,
            plugin,
            capabilities,
            body.record,
        )?;
        plan.push((*index, shape));
    }
    Ok(())
}

/// Answers what one step is directed as.
///
/// `PushFrameSave` and `PopFrameRestore` are the two opcodes whose frame
/// width rides in the immediate and whose saved bank rides in `aux`, because
/// the wire format packs their one `u32` operand as two `u16` halves. Every
/// other frame opcode carries its width where the schema says, so the pair is
/// named here rather than read off the layout.
fn shape_of<G>(
    step: &Step,
    previous: Option<&Step>,
    next: Option<&Step>,
    plugin: &G,
    capabilities: &Capabilities,
    record: u32,
) -> Result<Shape>
where
    G: Guard + ?Sized,
{
    if !plugin.admits_opcode(u32::from(step.opcode.tag())) {
        plugin.refuse(record, step.pc, Refusal::Opcode)?;
        return Ok(Shape::Refused);
    }
    if let Some(access) = passes::access(step.opcode) {
        let width = u32::from(access.width);
        let reads = matches!(access.direction, Direction::Read);
        let admitted = if reads {
            plugin.admits_access(step.immediate, width)
        } else {
            plugin.admits_write(step.immediate, width)
        };
        if !admitted {
            plugin.refuse(
                record,
                step.pc,
                if reads {
                    Refusal::Access
                } else {
                    Refusal::Write
                },
            )?;
            return Ok(Shape::Refused);
        }
        return Ok(if reads { Shape::Load } else { Shape::Store });
    }
    if let Some(access) = passes::vector_access(step.opcode) {
        let width = u32::from(access.width);
        let reads = matches!(access.direction, Direction::Read);
        let admitted = if reads {
            plugin.admits_access(step.immediate, width)
        } else {
            plugin.admits_write(step.immediate, width)
        };
        if !admitted {
            plugin.refuse(
                record,
                step.pc,
                if reads {
                    Refusal::Access
                } else {
                    Refusal::Write
                },
            )?;
            return Ok(Shape::Refused);
        }
        return Ok(if reads { Shape::Load } else { Shape::Store });
    }
    Ok(match step.opcode {
        Opcode::Nop => Shape::Folded,
        Opcode::PushFrame => {
            if next.is_some_and(|next| next.opcode == Opcode::StackAlloc32) {
                Shape::Folded
            } else {
                Shape::FrameOpen(NO_FRAME_BYTES, SAVES_NOTHING)
            }
        }
        Opcode::StackAlloc32 => Shape::FrameOpen(step.aux, SAVES_NOTHING),
        Opcode::StackFree32 => Shape::FrameClose(step.aux, SAVES_NOTHING),
        Opcode::PopFrame => {
            if previous
                .is_some_and(|previous| previous.opcode == Opcode::StackFree32)
            {
                Shape::Folded
            } else {
                Shape::FrameClose(NO_FRAME_BYTES, SAVES_NOTHING)
            }
        }
        Opcode::PushFrameSave => {
            let Ok(bytes) = u32::try_from(step.immediate) else {
                bail!(InvalidData, "a frame save names a negative frame width")
            };
            Shape::FrameOpen(bytes, step.aux)
        }
        Opcode::PopFrameRestore => {
            let Ok(bytes) = u32::try_from(step.immediate) else {
                bail!(
                    InvalidData,
                    "a frame restore names a negative frame width"
                )
            };
            Shape::FrameClose(bytes, step.aux)
        }
        Opcode::XmovFp => Shape::FramePointer,
        Opcode::Jump => Shape::Jump,
        Opcode::BrTable32 => {
            if step.table_len == 0 {
                bail!(InvalidData, "a table names no arm to reach")
            }
            Shape::Table(step.table_len)
        }
        Opcode::AtomicFence => Shape::Fence,
        opcode
            if matches!(opcode.operand_layout(), OperandLayout::Atomic)
                && ::polyasm_format::access::access(opcode)
                    .is_some_and(|shape| shape.atomic.is_some()) =>
        {
            Shape::Atomic
        }
        Opcode::Xwidemul64S | Opcode::Xwidemul64U => Shape::MultiplyWide,
        Opcode::Xadd128 | Opcode::Xsub128 => Shape::AddWide,
        Opcode::Xmadd32 | Opcode::Xmadd64 => {
            if step.regs[0] == step.regs[3] {
                Shape::MultiplyAccumulate
            } else if step.opcode == Opcode::Xmadd32 {
                Shape::MultiplyAdd(Opcode::XMul32, Opcode::Xadd32)
            } else {
                Shape::MultiplyAdd(Opcode::XMul64, Opcode::Xadd64)
            }
        }
        opcode if ::polyasm_format::transfer::calls_direct(opcode) => {
            match opcode.operand_layout() {
                OperandLayout::Target => Shape::Call(0),
                OperandLayout::RegistersTarget(named) => Shape::Call(named),
                _ => {
                    plugin.refuse(record, step.pc, Refusal::Shape)?;
                    bail!(
                        Unsupported,
                        "a direct call is spelled {} and carries no schema a \
                         walk reads its arguments from",
                        opcode.tag()
                    )
                }
            }
        }
        Opcode::CallIndirect => Shape::CallIndirect,
        Opcode::CallIndirectHost => Shape::HostCall,
        Opcode::Ret => Shape::Return,
        Opcode::Trap => Shape::Trap,
        opcode if constant(opcode) => Shape::Constant,
        Opcode::Xmov | Opcode::Vmov | Opcode::XmovLr => Shape::Move,
        Opcode::XSelect32
        | Opcode::XSelect64
        | Opcode::FSelect32
        | Opcode::FSelect64 => Shape::Select,
        opcode
            if matches!(
                opcode.operand_layout(),
                OperandLayout::ThreeRegistersU128
            ) =>
        {
            Shape::Shuffle
        }
        opcode if vectorial(opcode) => Shape::Vector,
        opcode if writes_first(opcode) => Shape::Unary,
        opcode if combines(opcode) => Shape::Binary,
        opcode => {
            if combines_constant(opcode) {
                if capabilities
                    .instructions
                    .contains(Instructions::FOLD_IMMEDIATE)
                {
                    Shape::BinaryConstant
                } else if step.regs[0] == step.regs[1] {
                    plugin.refuse(record, step.pc, Refusal::Shape)?;
                    bail!(
                        Unsupported,
                        "this machine folds no immediate, and a step that \
                         reads the register it writes leaves a walk nowhere \
                         to put one"
                    )
                } else {
                    let Some(widened) = widened(opcode) else {
                        plugin.refuse(record, step.pc, Refusal::Shape)?;
                        bail!(
                            Unsupported,
                            "no register-operand form answers {}",
                            opcode.tag()
                        )
                    };
                    Shape::BinaryMaterialised(widened)
                }
            } else if step.branches() {
                Shape::Branch
            } else {
                plugin.refuse(record, step.pc, Refusal::Shape)?;
                bail!(
                    Unsupported,
                    "this backend directs no step spelled {}",
                    opcode.tag()
                )
            }
        }
    })
}

/// Directs one record's surviving steps into `machine`.
///
/// `placed` says where every record of the program went and `here` which
/// machine this one is being directed into, which together are the whole of
/// what a call needs: a callee on this machine is entered directly, and one
/// anywhere else (another machine, or nowhere because it is interpreted)
/// becomes the seam directive instead. A caller with one machine hands an empty
/// `placed`, and every call is direct, which is what a program that is never
/// spread does.
///
/// It is read here rather than decided here on purpose. Which machine a body
/// belongs on is a [`::polytime_core::placement::Placement`]'s answer, and a
/// walk that chose for itself would be a backend naming targets.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "direct_record",
    level = tracing::Level::INFO,
    skip(bodies, body, options, plugin, machine, scratch),
    err(Display),
))]
pub fn direct<M, G>(
    bodies: &Bodies,
    body: &Body,
    options: &JitOptions,
    plugin: &G,
    machine: &mut M,
    scratch: &mut Vec<(u32, Shape)>,
    placed: &[Placed],
    here: usize,
) -> Result<u32>
where
    M: Machine + ?Sized,
    G: Guard + ?Sized,
{
    let capabilities = machine.capabilities();
    plan::<G>(bodies, body, options, plugin, &capabilities, scratch)?;
    let mut ordinals = Vec::new();
    let mut ordinal = 0_u32;
    for (index, shape) in scratch.iter() {
        ordinals.push((*index, ordinal));
        ordinal += shape.directives();
    }
    let named = |target: Option<u32>| -> Result<u32> {
        let resolved = bodies.live_at(target);
        let Some((_, ordinal)) = resolved.and_then(|resolved| {
            ordinals.iter().find(|(index, _)| *index == resolved)
        }) else {
            bail!(InvalidData, "a transfer names a step nothing survived")
        };
        Ok(*ordinal)
    };

    let mut arriving = Vec::new();
    let mut leaving = Vec::new();
    self::liveness(bodies, scratch, M::REGISTERS, &mut arriving, &mut leaving)?;
    let mut joined = Vec::new();
    self::arrivals(bodies, scratch, &mut joined)?;
    let mut narrow = Vec::new();
    self::narrowed(bodies, scratch, M::REGISTERS, &mut narrow)?;
    let mut chained = Vec::new();
    self::chained(bodies, scratch, M::REGISTERS, &arriving, &mut chained)?;

    machine.pressure(self::touching(bodies, scratch, M::REGISTERS)?);
    machine.open(body.record)?;
    let mut at_cell = Vec::new();
    machine.promote(self::promotable(
        bodies,
        scratch,
        M::REGISTERS,
        &mut at_cell,
    )?);
    machine.resident(self::residents(bodies, scratch, M::REGISTERS)?)?;
    let mut directives = 0_u32;
    for (position, (index, shape)) in scratch.iter().enumerate() {
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        held::<G>(step, M::REGISTERS, body.record, plugin)?;
        machine.at_pc(step.pc);
        if step.landed {
            let Some((_, ordinal)) = ordinals.get(position).copied() else {
                bail!(InvalidData, "a landing is planned with no ordinal")
            };
            machine.live(
                arriving.get(position).copied().unwrap_or(EVERY_REGISTER),
            );
            machine.joined(joined.get(position).copied().unwrap_or(true));
            machine.counted(narrow.get(position).copied().unwrap_or_default());
            machine.emit_label(ordinal)?;
            directives += 1;
        }
        machine.live(leaving.get(position).copied().unwrap_or(EVERY_REGISTER));
        machine.reaching(
            arriving.get(position).copied().unwrap_or(EVERY_REGISTER),
        );
        machine.at_cell(at_cell.get(position).copied().unwrap_or(false));
        machine.chained(chained.get(position).copied().unwrap_or(true));
        let operation = u32::from(step.opcode.tag());
        match shape {
            Shape::Folded => {}
            Shape::FrameOpen(bytes, saved) => {
                machine.emit_frame_open(*bytes, *saved)?
            }
            Shape::FrameClose(bytes, saved) => {
                machine.emit_frame_close(*bytes, *saved)?
            }
            Shape::FramePointer => machine.emit_frame_pointer(step.regs[0])?,
            Shape::Constant => {
                machine.emit_const(
                    operation,
                    step.regs[0],
                    u128::from(constant_of(step)),
                )?;
            }
            Shape::Move => {
                machine.emit_move(operation, step.regs[0], step.regs[1])?
            }
            Shape::Select => machine.emit_select(
                operation,
                step.regs[0],
                step.regs[1],
                step.regs[2],
                step.regs[3],
            )?,
            Shape::Unary => {
                machine.emit_unary(operation, step.regs[0], step.regs[1])?;
            }
            Shape::Vector => machine.emit_vector(
                operation,
                step.regs[0],
                step.regs[1],
                step.regs[2],
            )?,
            Shape::Shuffle => machine.emit_shuffle(
                operation,
                step.regs[0],
                step.regs[1],
                step.regs[2],
                bodies.mask_of(step),
            )?,
            Shape::Binary => machine.emit_binary(
                operation,
                step.regs[0],
                step.regs[1],
                step.regs[2],
            )?,
            Shape::BinaryConstant => machine.emit_binary_constant(
                operation,
                step.regs[0],
                step.regs[1],
                immediate_of(step),
            )?,
            Shape::BinaryMaterialised(widened) => {
                machine.emit_const(
                    u32::from(MATERIALISED_CONSTANT.tag()),
                    step.regs[0],
                    u128::from(immediate_of(step).to_unsigned()),
                )?;
                machine.emit_binary(
                    u32::from(widened.tag()),
                    step.regs[0],
                    step.regs[1],
                    step.regs[0],
                )?;
            }
            Shape::Load => machine.emit_load(
                operation,
                step.regs[0],
                step.regs[1],
                step.immediate,
            )?,
            Shape::Store => machine.emit_store(
                operation,
                step.regs[0],
                step.regs[1],
                step.immediate,
            )?,
            Shape::Jump => machine.emit_jump(named(step.target)?)?,
            Shape::Table(_) => {
                let arms = bodies.table(step);
                let Some((last, rest)) = arms.split_last() else {
                    bail!(InvalidData, "a table names no arm to reach")
                };
                for (at, arm) in rest.iter().enumerate() {
                    let Some(value) = u32::try_from_usize(at) else {
                        bail!(
                            InvalidData,
                            "a table carries more arms than an index names"
                        )
                    };
                    machine.emit_branch(
                        u32::from(Opcode::BrIfXeq32I32.tag()),
                        step.regs[0],
                        step.regs[0],
                        i64::from(value),
                        named(*arm)?,
                    )?;
                }
                machine.emit_jump(named(*last)?)?;
            }
            Shape::Fence => {
                machine.emit_atomic(operation, 0, 0, 0, 0)?;
            }
            Shape::Atomic => {
                machine.emit_atomic(
                    operation,
                    step.regs[0],
                    step.regs[1],
                    step.immediate,
                    step.regs[2],
                )?;
            }
            Shape::MultiplyWide => machine.emit_multiply_wide(
                operation,
                step.regs[0],
                step.regs[1],
                step.regs[2],
                step.regs[3],
            )?,
            Shape::AddWide => machine.emit_add_wide(
                operation,
                step.regs[0],
                step.regs[1],
                step.regs[2],
                step.regs[3],
                step.regs[4],
                step.regs[5],
            )?,
            Shape::MultiplyAccumulate => machine.emit_multiply_add(
                operation,
                step.regs[0],
                step.regs[1],
                step.regs[2],
                step.regs[3],
            )?,
            Shape::MultiplyAdd(multiply, add) => {
                machine.emit_binary(
                    u32::from(multiply.tag()),
                    step.regs[0],
                    step.regs[1],
                    step.regs[2],
                )?;
                machine.emit_binary(
                    u32::from(add.tag()),
                    step.regs[0],
                    step.regs[0],
                    step.regs[3],
                )?;
            }
            Shape::Branch => machine.emit_branch(
                operation,
                step.regs[0],
                step.regs[1],
                branch_immediate_of(step),
                named(step.target)?,
            )?,
            Shape::Call(carried) => {
                let record = entered(bodies, step)?;
                let Some(arguments) = step.regs.get(..usize::from(*carried))
                else {
                    bail!(
                        InvalidData,
                        "a call names more registers than a step holds"
                    )
                };
                match placed.get(record.to_usize()) {
                    Some(&elsewhere @ Placed::Machine(there))
                        if there != here =>
                    {
                        machine.emit_call_foreign(record, elsewhere)?
                    }
                    Some(&Placed::Interpreted) => machine
                        .emit_call_foreign(record, Placed::Interpreted)?,
                    _ => machine.emit_call(record, arguments)?,
                }
            }
            Shape::CallIndirect => {
                machine.emit_call_indirect(step.regs[0])?;
            }
            Shape::HostCall => machine.emit_host_call(step.aux)?,
            Shape::Return => machine.emit_return()?,
            Shape::Trap => machine.emit_trap(options.refusal, step.pc)?,
            Shape::Refused => {
                machine.emit_trap(options.refusal, step.pc)?;
            }
        }
        directives += shape.directives();
    }
    machine.close()?;
    Ok(directives)
}

/// Every guest register at once, which is what this walk answers where it
/// surrenders.
const EVERY_REGISTER: u32 = u32::MAX;

/// How many rounds the liveness fixpoint is given before it surrenders.
///
/// The equations are monotone over a lattice of one bit per guest register, so
/// a walk backwards over the plan settles in a handful of rounds for every
/// body a compiler emits. A body that has not settled by here is answered with
/// every register live rather than with whatever the last round held: a set
/// that is still growing is a set that is too small, and too small is the one
/// direction this analysis may never err in.
const LIVENESS_ROUNDS: usize = 64;

/// Whether one shape hands the register file to a reader this walk cannot see.
///
/// A shape named here is answered with every register read and none written,
/// so nothing before it is ever called dead. Over-approximating costs one
/// write-back the emission keeps and costs correctness nothing, which is why
/// the list is allowed to be longer than it has to be. What
/// each entry is waiting on, for whoever narrows it:
///
/// * [`Shape::Return`] and [`Shape::Trap`] hand the file to the caller. The
///   machine's own trap says the caller inspects the file afterwards to see
///   what the guest had reached, so both write every register back. Narrowing
///   these two is worth the most and needs the answer to one question: which
///   registers a stopped body's caller is entitled to read.
/// * [`Shape::Refused`] ends a body the same way a trap does.
/// * [`Shape::Call`], [`Shape::CallIndirect`] and [`Shape::HostCall`] leave the
///   body. What the entered side reads is its own business and no part of this
///   plan, so the file is current before every one of them.
/// * [`Shape::FrameOpen`] and [`Shape::FrameClose`] move the callee-saved bank
///   between the file and the frame. The set they move is carried as a bit set
///   the machine expands, so naming it here would be a second statement of a
///   layout only the machine holds.
/// * [`Shape::Table`] transfers to arms this walk would have to resolve one by
///   one. Every other transfer is resolved below; a table is left out because
///   nothing measured yet reaches one.
/// * [`Shape::Atomic`], [`Shape::Fence`], [`Shape::MultiplyWide`] and
///   [`Shape::AddWide`] name registers in slots whose direction this walk has
///   no separate statement of. Each is one reading of `banks` away from being
///   named exactly.
const fn surrenders(shape: &Shape) -> bool {
    matches!(
        shape,
        Shape::AddWide
            | Shape::Atomic
            | Shape::Call(_)
            | Shape::CallIndirect
            | Shape::Fence
            | Shape::FrameClose(_, _)
            | Shape::FrameOpen(_, _)
            | Shape::HostCall
            | Shape::MultiplyWide
            | Shape::Refused
            | Shape::Return
            | Shape::Table(_)
            | Shape::Trap
    )
}

/// Answers the bit one of a step's slots names, where that slot is an integer.
///
/// A slot naming another bank answers nothing, because the register cache this
/// feeds holds the integer file alone. A slot past the end of the step, or a
/// register past the end of the file, answers nothing as well: `held` refuses
/// such a step, and answering zero here keeps the shift inside the width
/// whatever order the two run in.
#[inline]
fn integer_bit(step: &Step, slot: usize, width: usize) -> u32 {
    let banks: Banks = step.opcode.banks();
    let named = banks.slots().get(slot).copied().flatten();
    let Some(register) = step.regs.get(slot).copied() else {
        return 0;
    };
    match named {
        Some(Bank::Integer) if usize::from(register) < width => {
            1_u32 << u32::from(register)
        }
        _ => 0,
    }
}

/// Answers the integer registers one step reads and the ones it writes.
///
/// The directions are the ones the emission below acts on, read off the same
/// shapes: whatever slot a shape hands a machine as the register it writes is
/// the slot named as written here. A shape [`surrenders`] answers for is never
/// asked.
fn traffic(shape: &Shape, step: &Step, width: usize) -> (u32, u32) {
    let bit = |slot: usize| integer_bit(step, slot, width);
    match shape {
        Shape::Folded | Shape::Jump => (0, 0),
        Shape::Constant | Shape::FramePointer => (0, bit(0)),
        Shape::Move
        | Shape::Unary
        | Shape::BinaryConstant
        | Shape::BinaryMaterialised(_)
        | Shape::Load => (bit(1), bit(0)),
        Shape::Binary | Shape::Vector | Shape::Shuffle => {
            (bit(1) | bit(2), bit(0))
        }
        Shape::Select => (bit(1) | bit(2) | bit(3), bit(0)),
        Shape::MultiplyAdd(_, _) => (bit(1) | bit(2) | bit(3), bit(0)),
        Shape::MultiplyAccumulate => {
            (bit(0) | bit(1) | bit(2) | bit(3), bit(0))
        }
        Shape::Store => (bit(0) | bit(1), 0),
        Shape::Branch => (bit(0) | bit(1), 0),
        _ => (EVERY_REGISTER, 0),
    }
}

/// Answers which registers a later step may still read, position by position.
///
/// `into` answers what is live where a step is arrived at, which is what a
/// landing's write-back owes its predecessors. `out` answers what is live
/// after it, which is what a transfer's write-back owes the edge it leaves on.
///
/// The equations are the ordinary ones, `into = read | (out & !written)` and
/// `out = union of into over the successors`, run backwards until nothing
/// moves. A single sweep answers this wrongly wherever a register is written
/// and read inside one turn of a loop: the read is reached again through the
/// back edge, and only the write that kills it before that read says so.
fn liveness(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    width: usize,
    into: &mut Vec<u32>,
    out: &mut Vec<u32>,
) -> Result<()> {
    let steps = plan.len();
    into.clear();
    out.clear();
    into.resize(steps, EVERY_REGISTER);
    out.resize(steps, EVERY_REGISTER);
    if width > u32::BITS.to_usize() {
        return Ok(());
    }

    let mut indices = Vec::with_capacity(steps);
    let mut read = Vec::with_capacity(steps);
    let mut written = Vec::with_capacity(steps);
    for (index, shape) in plan {
        indices.push(*index);
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let (reads, writes) = match surrenders(shape) {
            true => (EVERY_REGISTER, 0),
            false => self::traffic(shape, step, width),
        };
        read.push(reads);
        written.push(writes);
    }

    let at = |target: Option<u32>| -> Option<usize> {
        let resolved = bodies.live_at(target)?;
        indices.binary_search(&resolved).ok()
    };

    for slot in into.iter_mut() {
        *slot = 0;
    }
    for slot in out.iter_mut() {
        *slot = 0;
    }
    for _round in 0..LIVENESS_ROUNDS {
        let mut moved = false;
        for position in (0..steps).rev() {
            let Some((index, shape)) = plan.get(position) else {
                bail!(InvalidData, "a planned position names no step")
            };
            let Some(step) = bodies.steps().get(index.to_usize()) else {
                bail!(InvalidData, "a planned step names nothing in the arena")
            };
            let leaving = match (surrenders(shape), shape) {
                (true, _) => EVERY_REGISTER,
                (false, Shape::Jump) => match at(step.target) {
                    Some(there) => into.get(there).copied().unwrap_or_default(),
                    None => EVERY_REGISTER,
                },
                (false, Shape::Branch) => {
                    let taken = match at(step.target) {
                        Some(there) => {
                            into.get(there).copied().unwrap_or_default()
                        }
                        None => EVERY_REGISTER,
                    };
                    let next = match into.get(position + 1) {
                        Some(next) => *next,
                        None => EVERY_REGISTER,
                    };
                    taken | next
                }
                (false, _) => match into.get(position + 1) {
                    Some(next) => *next,
                    None => EVERY_REGISTER,
                },
            };
            let reads = read.get(position).copied().unwrap_or(EVERY_REGISTER);
            let writes = written.get(position).copied().unwrap_or_default();
            let arriving = reads | (leaving & !writes);
            let Some(before) = out.get_mut(position) else {
                bail!(InvalidData, "a planned position holds no leaving set")
            };
            moved |= *before != leaving;
            *before = leaving;
            let Some(after) = into.get_mut(position) else {
                bail!(InvalidData, "a planned position holds no arriving set")
            };
            moved |= *after != arriving;
            *after = arriving;
        }
        if !moved {
            return Ok(());
        }
    }
    for slot in into.iter_mut() {
        *slot = EVERY_REGISTER;
    }
    for slot in out.iter_mut() {
        *slot = EVERY_REGISTER;
    }
    Ok(())
}

/// Answers, position by position, whether a step sits on a chain some loop
/// carries around its own back edge.
///
/// Two additions that compute the same number are not the same instruction to
/// this host. A three-operand form spells the sum without the copy that a
/// two-operand one needs ahead of it, so it is one instruction where the pair
/// was two; it is also longer in latency and narrower in the ports it issues
/// on, while the copy it removes is the kind this host's renamer answers
/// without executing. Which of the two is cheaper is therefore not a property
/// of the addition at all. It is a property of what the addition's answer is
/// waited on by: a sum whose own operand is the previous turn's sum is a
/// distance every turn of the loop pays, and a sum nothing waits a turn for is
/// paid for in instructions alone.
///
/// So the question this answers is which sums the loop waits a turn for. A
/// register a loop *carries* is one that is live where the loop is arrived at
/// and written somewhere inside it: the turn reads what the previous turn
/// left, which is the definition of going round. A step whose written register
/// is carried and whose read registers include a carried one is a link of that
/// cycle. A step that reads a carried register and writes one nothing reads
/// next turn hangs off the cycle rather than sitting on it, and a step that
/// writes a carried register out of nothing carried begins the value afresh
/// every turn; neither is waited on.
///
/// A back edge is an edge to a position at or before the one it leaves, which
/// this plan's own numbering makes exact: [`plan`] holds the surviving steps
/// in the order the record spells them and [`successors`] answers a transfer
/// in that same numbering, so an edge that does not go forward is an edge that
/// goes round. The span between the two ends is taken as the loop, which names
/// more positions than the loop holds wherever a body sits between the header
/// and the back edge without being reached from it. Every such position only
/// adds registers to the carried set, and a register wrongly carried only
/// moves a step onto a chain, which is the answer the machine had before this
/// walk existed.
///
/// A width this walk cannot spell one bit per register for answers every
/// position chained, which leaves the machine exactly where it was.
fn chained(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    width: usize,
    arriving: &[u32],
    into: &mut Vec<bool>,
) -> Result<()> {
    let steps = plan.len();
    into.clear();
    into.resize(steps, true);
    if width > u32::BITS.to_usize() {
        return Ok(());
    }
    for slot in into.iter_mut() {
        *slot = false;
    }

    let mut indices = Vec::with_capacity(steps);
    let mut read = Vec::with_capacity(steps);
    let mut written = Vec::with_capacity(steps);
    for (index, shape) in plan {
        indices.push(*index);
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let (reads, writes) = match surrenders(shape) {
            true => (EVERY_REGISTER, 0),
            false => self::traffic(shape, step, width),
        };
        read.push(reads);
        written.push(writes);
    }

    let mut next = Vec::new();
    for tail in 0..steps {
        self::successors(bodies, plan, &indices, tail, &mut next)?;
        for head in next.iter() {
            if *head > tail {
                continue;
            }
            let Some(span) = written.get(*head..=tail) else {
                bail!(InvalidData, "a back edge spans no planned position")
            };
            let mut defined = 0_u32;
            for writes in span {
                defined |= *writes;
            }
            let entering =
                arriving.get(*head).copied().unwrap_or(EVERY_REGISTER);
            let carried = entering & defined;
            if carried == 0 {
                continue;
            }
            for position in *head..=tail {
                let writes = written.get(position).copied().unwrap_or_default();
                let reads =
                    read.get(position).copied().unwrap_or(EVERY_REGISTER);
                if writes & carried == 0 || reads & carried == 0 {
                    continue;
                }
                let Some(slot) = into.get_mut(position) else {
                    bail!(InvalidData, "a spanned position holds no answer")
                };
                *slot = true;
            }
        }
    }
    Ok(())
}

/// Answers the record one call enters.
///
/// The body is found by the range the target sits inside, not by matching a
/// first step: an empty body's first live step is the next body's, so
/// matching on it answers whichever body the search reached first. Landing
/// anywhere but a body's own first step is refused rather than entered,
/// because a call is a transfer to a whole body and nothing else.
fn entered(bodies: &Bodies, step: &Step) -> Result<u32> {
    let Some(target) = bodies.live_at(step.target) else {
        bail!(InvalidData, "a call names nothing that survived")
    };
    let Some(body) = bodies
        .bodies()
        .iter()
        .find(|body| Bodies::range(body).contains(&target.to_usize()))
    else {
        bail!(InvalidData, "a call reaches outside every body")
    };
    if bodies.live_at(Some(body.first)) != Some(target) {
        bail!(InvalidData, "a call reaches into the middle of a body")
    }
    Ok(body.record)
}

/// Answers what one record asks of whatever runs it.
///
/// Every field is read off the steps that survived the passes, so what comes
/// back describes the body a machine would actually be handed and not the one
/// the frontend wrote. This is the half of a placement that belongs to the
/// program; the other half is what each machine says of itself, and only a
/// [`::polytime_core::placement::Placement`] sees both.
///
/// Two of the fields are not read off the steps and they are the two that say
/// where an attribute came from. `requested` is what the image claimed, which
/// is worth nothing on its own (an image is bytes and whoever holds the file
/// wrote them), and `plugin` answers what something that walked the IR is
/// prepared to state. A build that assembled no plugin states nothing, so no
/// machine demanding a condition takes any record, which is why turning checks
/// off turns offloading off rather than turning verification off.
pub fn demands<G>(
    bodies: &Bodies,
    body: &Body,
    plugin: &G,
    requested: Attributes,
) -> Demands
where
    G: Guard + ?Sized,
{
    let mut answer = Demands {
        record: Some(body.record),
        requested,
        proven: plugin.proven(body.record),
        ..Demands::NONE
    };
    for step in bodies.window(body) {
        if !step.live {
            continue;
        }
        answer.steps += 1;
        if let Some(access) = passes::access(step.opcode) {
            let width = u32::from(access.width);
            if width > answer.widest_access {
                answer.widest_access = width;
            }
        }
        if step
            .opcode
            .banks()
            .slots()
            .iter()
            .flatten()
            .any(|bank| matches!(bank, Bank::Vector))
        {
            answer.needs |= Needs::VECTOR;
        } else if step.opcode.tag() >= Opcode::Fload32BeO32.tag() {
            answer.needs |= Needs::FLOATING;
        }
        if matches!(
            step.opcode,
            Opcode::XDiv32S
                | Opcode::XDiv32U
                | Opcode::XDiv64S
                | Opcode::XDiv64U
                | Opcode::XRem32S
                | Opcode::XRem32U
                | Opcode::XRem64S
                | Opcode::XRem64U
        ) {
            answer.needs |= Needs::DIVIDE;
        }
        if matches!(step.opcode, Opcode::CallIndirectHost) {
            answer.needs |= Needs::HOST_CALL;
        }
        if matches!(step.opcode, Opcode::CallIndirect) {
            answer.needs |= Needs::INDIRECT_CALL;
        }
    }
    answer
}

/// Refuses a step naming a register the machine's file does not carry.
///
/// PolyASM names thirty-two registers and a machine says how many it holds,
/// and nothing before this compared the two. A machine with a narrower file
/// handed a step that names past its end reaches off the end of an array
/// whose length is the whole point of `REGISTERS` being on the trait.
///
/// Which slots hold a register is [`Banks`]'s answer and not a count. A
/// `PackedU6` shift keeps its amount in the third slot as a number up to
/// sixty-three, and the registry says so by leaving that slot unnamed; a check
/// that read all six slots as registers refused every one of those shifts for
/// naming register sixty-three, which no step of them does. An unnamed slot
/// decodes as zero and is skipped here rather than compared, so the only
/// numbers this reaches are the ones the format calls registers.
fn held<G>(step: &Step, registers: usize, record: u32, plugin: &G) -> Result<()>
where
    G: Guard + ?Sized,
{
    let banks: &Banks = &step.opcode.banks();
    if banks
        .slots()
        .iter()
        .zip(step.regs.iter())
        .filter(|(bank, _)| bank.is_some())
        .any(|(_, register)| usize::from(*register) >= registers)
    {
        plugin.refuse(record, step.pc, Refusal::File)?;
        bail!(
            InvalidInput,
            "a step names a register past the end of the file this machine \
             carries"
        )
    }
    Ok(())
}

/// The machine that writes nothing down and counts what it is asked for.
///
/// [`crate::JitBackend::extent`] runs the very walk
/// [`crate::JitBackend::reach`] runs, against this, so the count it answers is
/// what the walk does, with no second description of it kept in step by
/// hand.
#[derive(Copy, Clone, Debug)]
pub struct Counting {
    capabilities: Capabilities,
    directives: u32,
    linear: [u8; 0],
    registers: [u64; REGISTER_SET_WIDTH],
    widest: u32,
    records: u32,
    opened: u32,
}

impl Counting {
    /// Reads a counter that answers what `capabilities` says.
    #[inline]
    pub const fn new(capabilities: Capabilities) -> Self {
        Self {
            capabilities,
            directives: 0,
            linear: [],
            registers: [0; REGISTER_SET_WIDTH],
            widest: 0,
            records: 0,
            opened: 0,
        }
    }

    /// Answers how many records are opened.
    #[inline]
    pub const fn records(&self) -> u32 {
        self.records
    }

    /// Answers how many directives are issued.
    #[inline]
    pub const fn directives(&self) -> u32 {
        self.directives
    }

    /// Answers the most directives any one record took.
    #[inline]
    pub const fn widest(&self) -> u32 {
        self.widest
    }

    /// Counts one directive against the record that is open.
    #[inline]
    fn one(&mut self) -> Result<()> {
        self.directives = self.directives.saturating_add(1);
        self.opened = self.opened.saturating_add(1);
        Ok(())
    }
}

impl Environment for Counting {
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(Unsupported, "a counter runs nothing")
    }

    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        bail!(Unsupported, "a counter runs nothing")
    }
}

impl Emitter for Counting {
    /// Nothing, because this machine has not been given a selection yet.
    ///
    /// The unit type is the truthful answer while [`Machine::select`] and
    /// [`Machine::finish`] are the refusing defaults: naming a real
    /// instruction here would say bytes come out of that pair, and none do.
    /// It becomes this target's own instruction when the lowering below moves
    /// into a selection.
    type Emit = ();

    /// The PolyASM register set, because a counter refuses nothing.
    ///
    /// The spec's own width, so counting a walk never declines a step a real
    /// machine would have taken; a narrower file here would make the count
    /// depend on this type rather than on the program being counted.
    const REGISTERS: usize = REGISTER_SET_WIDTH;

    #[inline]
    fn open(&mut self, _record: u32) -> Result<()> {
        self.opened = 0;
        self.records += 1;
        Ok(())
    }

    #[inline]
    fn close(&mut self) -> Result<usize> {
        if self.opened > self.widest {
            self.widest = self.opened;
        }
        Ok(self.opened.to_usize())
    }

    #[inline]
    fn emit_const(
        &mut self,
        _operation: u32,
        _register: u8,
        _value: u128,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_move(
        &mut self,
        _operation: u32,
        _into: u8,
        _from: u8,
    ) -> Result<()> {
        self.one()
    }

    /// Counts the one directive a widening multiply is.
    ///
    /// Overridden for the same reason the two below are: the trait's default
    /// refuses, and a counter that refused would say a walk stops where a
    /// machine with the step goes on.
    #[inline]
    fn emit_multiply_wide(
        &mut self,
        _operation: u32,
        _low: u8,
        _high: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        self.one()
    }

    /// Counts the one directive a fused multiply-add is.
    ///
    /// Overridden rather than inherited for the same reason the select below
    /// is: the trait's default refuses, and a counter that refused would say
    /// a walk stops where a machine with the step goes on.
    #[inline]
    fn emit_multiply_add(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
        _addend: u8,
    ) -> Result<()> {
        self.one()
    }

    /// Counts the one directive a select is.
    ///
    /// Overridden rather than inherited: the trait's default refuses, and a
    /// counter that refused would answer that a walk stops where a machine
    /// with a conditional move goes on.
    #[inline]
    fn emit_select(
        &mut self,
        _operation: u32,
        _into: u8,
        _condition: u8,
        _when_true: u8,
        _when_false: u8,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_binary(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_binary_constant(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _immediate: i64,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_load(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _offset: i64,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_store(
        &mut self,
        _operation: u32,
        _from: u8,
        _base: u8,
        _offset: i64,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_jump(&mut self, _target: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_branch(
        &mut self,
        _operation: u32,
        _left: u8,
        _right: u8,
        _immediate: i64,
        _target: u32,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_label(&mut self, _step: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_frame_pointer(&mut self, _into: u8) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_call(&mut self, _record: u32, _arguments: &[u8]) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_call_indirect(&mut self, _register: u8) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_host_call(&mut self, _ordinal: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_frame_open(&mut self, _bytes: u32, _saved: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_frame_close(&mut self, _bytes: u32, _saved: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_unary(
        &mut self,
        _operation: u32,
        _into: u8,
        _from: u8,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_memory(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _count: u8,
    ) -> Result<()> {
        self.one()
    }

    /// Answers what any machine of this capability would answer.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        bytes: u64,
    ) -> Result<bool> {
        self.one()?;
        Ok(self.capabilities.expands_copy(bytes))
    }

    #[inline]
    fn emit_vector(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_atomic(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _offset: i64,
        _operand: u8,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_add_wide(
        &mut self,
        _operation: u32,
        _low: u8,
        _high: u8,
        _left_low: u8,
        _left_high: u8,
        _right_low: u8,
        _right_high: u8,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_shuffle(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
        _mask: u128,
    ) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_trap(&mut self, _kind: u32, _pc: u32) -> Result<()> {
        self.one()
    }

    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.one()
    }
}

/// What one guest register holds, wherever a walk can name it.
///
/// Three answers and not a lattice: a walk needs to know which registers form
/// an address inside the record's own frame, and the only arithmetic that
/// forms one is the stack pointer plus a number. Anything else is
/// [`Known::Nothing`], which is the answer that promotes nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Known {
    /// Nothing this walk can name.
    Nothing,
    /// This number, and no address.
    Number(i64),
    /// This many bytes above the stack pointer the frame was opened at.
    Stack(i64),
}

/// Answers whether one step hands the guest's memory to somebody else.
///
/// A call, a computed call, a host operation, an indivisible access and a
/// fence all reach memory this walk cannot name, so a cell a host register
/// stands for is written back before one and read again after it. Which is
/// why what matters about them here is only whether a promoted access is
/// reachable *from* one: everything else about them is the machine's to
/// answer.
const fn foreign(shape: &Shape) -> bool {
    matches!(
        shape,
        Shape::Atomic
            | Shape::Call(_)
            | Shape::CallIndirect
            | Shape::Fence
            | Shape::HostCall
    )
}

/// Answers the integer registers one step reads, for the escape question.
///
/// Apart from [`traffic`] because that answers `EVERY_REGISTER` wherever it
/// cannot name a shape's operands, and a set that names every register would
/// call every frame address escaped. The shapes it cannot name each read a
/// bounded list, and a frame opening or closing reads the stack pointer
/// without letting it out, which is why those two answer nothing at all.
fn escapes_through(shape: &Shape, step: &Step, width: usize) -> u32 {
    let bit = |slot: usize| integer_bit(step, slot, width);
    match shape {
        Shape::FrameOpen(_, _)
        | Shape::FrameClose(_, _)
        | Shape::Fence
        | Shape::Refused
        | Shape::Return
        | Shape::Trap => 0,
        Shape::Table(_) => bit(0),
        Shape::AddWide | Shape::MultiplyWide => {
            bit(0) | bit(1) | bit(2) | bit(3)
        }
        Shape::Call(carried) => {
            let mut named = 0_u32;
            for slot in 0..usize::from(*carried) {
                named |= bit(slot);
            }
            named
        }
        Shape::CallIndirect => bit(0),
        Shape::HostCall => {
            let mut named = 0_u32;
            for slot in 0..ARGUMENT_WINDOW {
                named |= match u32::try_from_usize(slot) {
                    Some(register) if slot < width => 1_u32 << register,
                    _ => 0,
                };
            }
            named
        }
        _ => traffic(shape, step, width).0,
    }
}

/// Answers the integer registers one step writes, where the walk can name
/// them.
///
/// A shape [`foreign`] answers for is left out: what it writes is the
/// callee's answer, and no promoted access is reachable from one, so nothing
/// a promotion rests on can read what it left.
fn writes_of(shape: &Shape, step: &Step, width: usize) -> u32 {
    let bit = |slot: usize| integer_bit(step, slot, width);
    match shape {
        Shape::AddWide | Shape::MultiplyWide => bit(0) | bit(1),
        Shape::Fence
        | Shape::Refused
        | Shape::Return
        | Shape::Table(_)
        | Shape::Trap => 0,
        Shape::Atomic
        | Shape::Call(_)
        | Shape::CallIndirect
        | Shape::HostCall => 0,
        Shape::FrameOpen(_, _) | Shape::FrameClose(_, _) => {
            match ::polyasm_format::executable::STACK_POINTER.try_to_u8() {
                Some(register) if usize::from(register) < width => {
                    1_u32 << u32::from(register)
                }
                _ => 0,
            }
        }
        _ => traffic(shape, step, width).1,
    }
}

/// Answers which positions one step can reach.
///
/// The successors are the walk's own, not the guest's: a transfer names a
/// step index and this answers the position that index was planned at, so a
/// reachability question is asked in the same numbering everything else here
/// uses.
fn successors(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    indices: &[u32],
    position: usize,
    into: &mut Vec<usize>,
) -> Result<()> {
    into.clear();
    let Some((index, shape)) = plan.get(position) else {
        bail!(InvalidData, "a planned position names no step")
    };
    let Some(step) = bodies.steps().get(index.to_usize()) else {
        bail!(InvalidData, "a planned step names nothing in the arena")
    };
    let at = |target: Option<u32>| -> Option<usize> {
        let resolved = bodies.live_at(target)?;
        indices.binary_search(&resolved).ok()
    };
    match shape {
        Shape::Refused | Shape::Return | Shape::Trap => {}
        Shape::Jump => {
            if let Some(there) = at(step.target) {
                into.push(there);
            }
        }
        Shape::Table(_) => {
            for arm in bodies.table(step) {
                if let Some(there) = at(*arm) {
                    into.push(there);
                }
            }
        }
        Shape::Branch => {
            if let Some(there) = at(step.target) {
                into.push(there);
            }
            if position + 1 < plan.len() {
                into.push(position + 1);
            }
        }
        _ => {
            if position + 1 < plan.len() {
                into.push(position + 1);
            }
        }
    }
    Ok(())
}

/// Answers, for every planned position, whether more than one edge arrives.
///
/// One forward sweep over the plan, adding one to every position each
/// position transfers to or falls into, with the record's own entry counted
/// against its first position. Nothing here is a fixpoint: an edge is a fact
/// about one step's shape and its target, and [`successors`] already answers
/// both.
///
/// A position no edge reaches is answered as reached by one. Zero edges means
/// the position is unreachable, and code nothing reaches is emitted whatever
/// is said about it; answering it as joined would cost a write-back in a body
/// that never runs.
///
/// Every transfer this backend plans names a step of the same record, so the
/// count is exact rather than a lower bound. A shape whose target this walk
/// could not resolve contributes no edge, which would make a landing look
/// less joined than it is, so an unresolved target is refused rather than
/// dropped: [`successors`] answers `Shape::Jump` and `Shape::Branch` with no
/// target only where the plan holds no such step, and that is a body this
/// backend already refuses to emit.
fn arrivals(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    into: &mut Vec<bool>,
) -> Result<()> {
    into.clear();
    into.resize(plan.len(), false);
    let mut indices = Vec::with_capacity(plan.len());
    for (index, _) in plan {
        indices.push(*index);
    }
    let mut counted = Vec::new();
    counted.resize(plan.len(), 0_u32);
    if let Some(slot) = counted.first_mut() {
        *slot = slot.saturating_add(1);
    }
    let mut next = Vec::new();
    for position in 0..plan.len() {
        self::successors(bodies, plan, &indices, position, &mut next)?;
        for there in next.iter() {
            let Some(slot) = counted.get_mut(*there) else {
                bail!(InvalidData, "a successor names no planned position")
            };
            *slot = slot.saturating_add(1);
        }
    }
    for (position, slot) in into.iter_mut().enumerate() {
        *slot = match counted.get(position) {
            Some(edges) => *edges > 1,
            None => true,
        };
    }
    Ok(())
}

/// Whether one step is the one that leaves a register's upper half zero.
///
/// The three widening moves and nothing else. Each writes a value whose upper
/// thirty-two bits are zero by what the format says the step *means*, so the
/// answer holds of the value and not of any host that carries it: it is still
/// true after the value is written into the register file and read back out.
///
/// The thirty-two-bit arithmetic of some hosts leaves the same zeros behind,
/// and none of it is named here. That is a property of one host's encoding and
/// not of the step, and a walk that read it would be stating a machine's
/// instruction selection a second time. The set this answers is therefore
/// smaller than the truth, which is the direction that costs an instruction
/// rather than a value.
fn widening(shape: &Shape, step: &Step) -> bool {
    matches!(shape, Shape::Unary)
        && matches!(
            step.opcode,
            Opcode::Zext8 | Opcode::Zext16 | Opcode::Zext32
        )
}

/// Answers, position by position, the guest registers every edge into that
/// position agrees are already counted narrow.
///
/// A machine that holds "this register's upper half is zero" holds it for as
/// long as it walked every instruction that could have written the register.
/// At a landing it did not, so the whole set is dropped there, and a machine
/// that walked no landing yet has counted nothing.
///
/// This answers what the edges agree on, so the drop takes only what they
/// disagree about. On `demo-guest-yield` that is worth **exactly zero bytes**:
/// the image emitted with this answer read is byte-identical to the one
/// emitted without it, across 5,582 records. The guest's 35,784 truncations
/// whose operand and answer are one host register are redundant because of the
/// arithmetic *above* them, not because of anything on the other side of a
/// landing, and the machine reads that off its own operand size. The zero is
/// kept and not deleted because it is the measurement: it says the run
/// boundary is not what this guest's truncations are waiting on.
///
/// Each position carries the set every path into it
/// agrees on: an unreached position takes the first answer that arrives, and a
/// reached one keeps the intersection. Intersection is the only direction a set
/// moves after the first arrival, so a position changes at most thirty-two
/// times and the worklist empties. The record's own entry starts empty, because
/// a caller walked none of this body's steps.
///
/// A step [`widening`] names puts its written register in; every other write
/// takes its register out; and a step that [`surrenders`] the file empties the
/// set outright, because whoever the file is handed to may write any of it and
/// this walk has no plan of what they do.
///
/// A width this walk cannot spell one bit per register for answers the empty
/// set everywhere, which leaves the machine exactly where it was.
fn narrowed(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    width: usize,
    into: &mut Vec<u32>,
) -> Result<()> {
    into.clear();
    into.resize(plan.len(), 0);
    if width > u32::BITS.to_usize() {
        return Ok(());
    }

    let mut indices = Vec::with_capacity(plan.len());
    for (index, _) in plan {
        indices.push(*index);
    }
    let mut visited = Vec::new();
    visited.resize(plan.len(), false);
    let Some(entry) = visited.first_mut() else {
        return Ok(());
    };
    *entry = true;

    let mut pending = alloc::vec![0_usize];
    let mut leaving = Vec::new();
    while let Some(position) = pending.pop() {
        let Some((index, shape)) = plan.get(position) else {
            bail!(InvalidData, "a planned position names no step")
        };
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let Some(arriving) = into.get(position).copied() else {
            bail!(InvalidData, "a reached position carries no counted set")
        };
        let carried = match self::surrenders(shape) {
            true => 0,
            false => {
                let (_, writes) = self::traffic(shape, step, width);
                match self::widening(shape, step) {
                    true => (arriving & !writes) | writes,
                    false => arriving & !writes,
                }
            }
        };
        self::successors(bodies, plan, &indices, position, &mut leaving)?;
        for there in leaving.iter() {
            let Some(seen) = visited.get(*there).copied() else {
                bail!(InvalidData, "a transfer names a position off the plan")
            };
            let Some(state) = into.get_mut(*there) else {
                bail!(InvalidData, "a reached position carries no counted set")
            };
            let agreed = match seen {
                true => *state & carried,
                false => carried,
            };
            let moved = !seen || agreed != *state;
            *state = agreed;
            if let Some(slot) = visited.get_mut(*there) {
                *slot = true;
            }
            if moved {
                pending.push(*there);
            }
        }
    }
    for (position, slot) in into.iter_mut().enumerate() {
        if !visited.get(position).copied().unwrap_or(false) {
            *slot = 0;
        }
    }
    Ok(())
}

/// Answers which positions are reachable from a set of starting ones.
///
/// A plain worklist, because a record is a few hundred positions and the
/// question is asked three times. `blocked` is the position a path may not
/// pass through, which is what turns reachability into the domination
/// question a promotion rests on: a definition dominates every use exactly
/// when no use is reachable from the record's first position without passing
/// it.
fn reaches(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    indices: &[u32],
    from: &[usize],
    blocked: Option<usize>,
    seen: &mut Vec<bool>,
) -> Result<()> {
    seen.clear();
    seen.resize(plan.len(), false);
    let mut pending = Vec::new();
    let mut next = Vec::new();
    for start in from {
        if Some(*start) == blocked {
            continue;
        }
        if seen.get(*start).copied().unwrap_or(true) {
            continue;
        }
        if let Some(slot) = seen.get_mut(*start) {
            *slot = true;
        }
        pending.push(*start);
    }
    while let Some(position) = pending.pop() {
        self::successors(bodies, plan, indices, position, &mut next)?;
        for there in next.iter() {
            if Some(*there) == blocked {
                continue;
            }
            if seen.get(*there).copied().unwrap_or(true) {
                continue;
            }
            if let Some(slot) = seen.get_mut(*there) {
                *slot = true;
            }
            pending.push(*there);
        }
    }
    Ok(())
}

/// One access of the guest's memory the walk placed inside the frame.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Reached {
    /// Where the access sits in the plan.
    position: usize,
    /// The guest register that carries the address.
    base: u8,
    /// The displacement the access carries.
    displacement: i64,
    /// How far above the record's own stack pointer the access begins.
    offset: i64,
    /// How many bytes it touches.
    bytes: u8,
    /// Whether it writes rather than reads.
    writes: bool,
    /// Whether the value it carries belongs to the integer file.
    integer: bool,
    /// Whether a load through it fills the register with the sign it read.
    signed: bool,
}

/// Answers the value one step leaves in every register it writes.
///
/// Read twice by the walk that promotes: once at every point of every path
/// while a fixed point is reached, and once more over the states that fixed
/// point settled on, while the accesses are read off them. One spelling
/// because the two readings have to agree; two would be two chances to
/// disagree.
fn carries(
    shape: &Shape,
    step: &Step,
    frame_bytes: i64,
    known: &[Known],
) -> Known {
    let carried = |slot: usize| -> Known {
        step.regs
            .get(slot)
            .copied()
            .map(usize::from)
            .and_then(|register| known.get(register).copied())
            .unwrap_or(Known::Nothing)
    };
    match shape {
        Shape::FrameOpen(_, _) => Known::Stack(0),
        Shape::FrameClose(_, _) => Known::Nothing,
        Shape::FramePointer => Known::Stack(frame_bytes),
        Shape::Constant => match i64::try_from(self::constant_of(step)) {
            Ok(value) => Known::Number(value),
            Err(_) => Known::Nothing,
        },
        Shape::Move => carried(1),
        Shape::Unary => match step.opcode {
            Opcode::Zext32 => match carried(1) {
                Known::Stack(offset) => Known::Stack(offset),
                _ => Known::Nothing,
            },
            _ => Known::Nothing,
        },
        Shape::Binary => match (step.opcode, carried(1), carried(2)) {
            (
                Opcode::Xadd32 | Opcode::Xadd64,
                Known::Stack(offset),
                Known::Number(value),
            )
            | (
                Opcode::Xadd32 | Opcode::Xadd64,
                Known::Number(value),
                Known::Stack(offset),
            ) => match offset.checked_add(value) {
                Some(sum) => Known::Stack(sum),
                None => Known::Nothing,
            },
            _ => Known::Nothing,
        },
        Shape::BinaryConstant => match (step.opcode, carried(1)) {
            (
                Opcode::Xadd32U8
                | Opcode::Xadd32U32
                | Opcode::Xadd64U8
                | Opcode::Xadd64U32,
                Known::Stack(offset),
            ) => match offset.checked_add(step.immediate) {
                Some(sum) => Known::Stack(sum),
                None => Known::Nothing,
            },
            (
                Opcode::Xsub32U8
                | Opcode::Xsub32U32
                | Opcode::Xsub64U8
                | Opcode::Xsub64U32,
                Known::Stack(offset),
            ) => match offset.checked_sub(step.immediate) {
                Some(difference) => Known::Stack(difference),
                None => Known::Nothing,
            },
            _ => Known::Nothing,
        },
        _ => Known::Nothing,
    }
}

/// Answers what every register holds at every point a record can reach.
///
/// A single sweep down the plan would answer it only where a register is
/// written once, because a second write it has not read yet would make the
/// first answer a lie further down. The guest writes the address of its own
/// local into whichever register was free, over and over, so that restriction
/// throws away almost every address there is.
///
/// A fixed point asks instead. Each position carries the answer every path
/// into it agrees on: an unreached position takes the first answer that
/// arrives, and a reached one keeps a register's value where the arriving
/// path agrees and forgets it where it does not. Forgetting is the only
/// direction a value moves after the first arrival, so a register changes at
/// most once per position and the worklist empties.
///
/// `visited` answers which positions a path reaches at all. A position no
/// path reaches executes never, and reading an access off one would promote
/// on the strength of a step nothing runs.
fn settles(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    indices: &[u32],
    width: usize,
    frame_bytes: i64,
    states: &mut Vec<Vec<Known>>,
    visited: &mut Vec<bool>,
) -> Result<()> {
    states.clear();
    visited.clear();
    for _ in plan.iter() {
        states.push(alloc::vec![Known::Nothing; width]);
        visited.push(false);
    }
    let Some(entry) = visited.first_mut() else {
        return Ok(());
    };
    *entry = true;

    let mut pending = alloc::vec![0_usize];
    let mut leaving = Vec::new();
    let mut carried = alloc::vec![Known::Nothing; width];
    while let Some(position) = pending.pop() {
        let Some((index, shape)) = plan.get(position) else {
            bail!(InvalidData, "a planned position names no step")
        };
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let Some(state) = states.get(position) else {
            bail!(InvalidData, "a reached position carries no state")
        };
        carried.clear();
        carried.extend_from_slice(state);
        let answer = self::carries(shape, step, frame_bytes, &carried);
        let written = self::writes_of(shape, step, width);
        for register in 0..width {
            let named = u32::try_from_usize(register)
                .is_some_and(|slot| written & (1_u32 << slot) != 0);
            if !named {
                continue;
            }
            if let Some(slot) = carried.get_mut(register) {
                *slot = answer;
            }
        }
        self::successors(bodies, plan, indices, position, &mut leaving)?;
        for there in leaving.iter() {
            let Some(seen) = visited.get(*there).copied() else {
                bail!(InvalidData, "a transfer names a position off the plan")
            };
            let Some(state) = states.get_mut(*there) else {
                bail!(InvalidData, "a reached position carries no state")
            };
            let mut moved = !seen;
            for register in 0..width {
                let (Some(before), Some(after)) = (
                    state.get(register).copied(),
                    carried.get(register).copied(),
                ) else {
                    continue;
                };
                let merged = match seen && before != after {
                    true => Known::Nothing,
                    false => after,
                };
                if merged != before {
                    moved = true;
                }
                if let Some(slot) = state.get_mut(register) {
                    *slot = merged;
                }
            }
            if let Some(slot) = visited.get_mut(*there) {
                *slot = true;
            }
            if moved {
                pending.push(*there);
            }
        }
    }
    Ok(())
}

/// Answers how many distinct guest registers one record names.
///
/// The union of what [`traffic`] says every step reads and writes, counted
/// once. It bounds how many host registers a record can usefully hold guest
/// ones in: a slot standing for a register the record never names holds
/// nothing, and a machine that buys its widest slots with a save at the head
/// of a record and a restore at each of its exits pays for those slots
/// whether or not anything fills them.
///
/// A step that surrenders the file is left out, exactly as [`residents`]
/// leaves it out and for the same reason: the set it is answered with is
/// every register, which is a statement about what a caller may read and not
/// about what this record names. Leaving it out can only make the answer
/// smaller, and a smaller answer buys a narrower bank, which is the bank
/// every record had before there was a wider one to buy.
fn touching(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    width: usize,
) -> Result<u32> {
    if width == 0 || width > u32::BITS.to_usize() {
        return Ok(u32::BITS);
    }
    let mut named = 0_u32;
    for (index, shape) in plan.iter() {
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        if self::foreign(shape) || self::surrenders(shape) {
            continue;
        }
        let (reads, writes) = self::traffic(shape, step, width);
        named |= reads | writes;
    }
    Ok(named.count_ones())
}

/// Answers the guest registers a machine may keep in host ones for the whole
/// of this record.
///
/// The write-back a landing costs is the largest single thing in what this
/// crate emits, and it is there for one reason: a host register standing for
/// a guest one stands for it at a *point*, so an edge arriving from
/// somewhere else finds the host register holding whatever its own path left.
/// A landing therefore writes the file and empties the cache, and the loop
/// behind it reads every value it carries back out of memory once a turn.
///
/// A register held for the whole record has no such point. The assignment is
/// the record's, so every edge into every landing agrees about it by
/// construction, and that is the fixpoint: not one computed over the edges,
/// but one made true by refusing to let the placement vary. What it costs is
/// a load where the record begins and a write-back wherever the file is
/// handed to somebody else, which is a call, a host operation, a return and a
/// trap, and the machine already stands at every one of those.
///
/// So the only question left is *which* registers pay for that, and the
/// answer is the ones a record touches most. A count over the plan answers
/// it: [`traffic`] names the integer registers each step reads and writes,
/// and the steps it cannot name are left out of the count rather than
/// answered as every register, because a step that surrenders the file is one
/// of the points a resident register is written back at and never a reason to
/// hold one.
///
/// Two things disqualify a record outright. One with no landing carries
/// nothing around a loop, so residency would buy a write-back it never had.
/// And an entry is what residency is *paid* for: every one of them writes the
/// whole bank back and reads it again, which is two instructions per resident
/// register per entry, so a register has to be touched more than four times
/// an entry before holding it is cheaper than not. Measuring the weaker
/// answer, twice an entry, put 25,615 more file reads into the emitted image
/// than it took out, against 40,831 fewer writes, and grew it by 191,666
/// bytes: the reads a bank owes at an entry are the whole cost and the count
/// has to clear them.
fn residents(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    width: usize,
) -> Result<u32> {
    if width == 0 || width > u32::BITS.to_usize() {
        return Ok(0);
    }
    let mut landings = 0_usize;
    let mut entries = 0_usize;
    let mut counts = Vec::new();
    counts.resize(width, 0_usize);
    for (index, shape) in plan.iter() {
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        if step.landed {
            landings += 1;
        }
        if self::foreign(shape) {
            entries += 1;
            continue;
        }
        if self::surrenders(shape) {
            continue;
        }
        let (reads, writes) = self::traffic(shape, step, width);
        for register in 0..width {
            let named = u32::try_from_usize(register)
                .is_some_and(|slot| (reads | writes) & (1_u32 << slot) != 0);
            if let (true, Some(count)) = (named, counts.get_mut(register)) {
                *count += 1;
            }
        }
    }
    if landings == 0 {
        return Ok(0);
    }
    let Some(floor) =
        entries.checked_mul(4).and_then(|paid| paid.checked_add(2))
    else {
        return Ok(0);
    };

    let mut offered = 0_u32;
    for _ in 0..RESIDENT_BANK {
        let best = counts
            .iter()
            .enumerate()
            .filter(|(register, count)| {
                **count > floor
                    && u32::try_from_usize(*register)
                        .is_some_and(|slot| offered & (1_u32 << slot) == 0)
            })
            .max_by_key(|(_, count)| **count)
            .map(|(register, _)| register);
        let Some(register) = best.and_then(u32::try_from_usize) else {
            break;
        };
        offered |= 1_u32 << register;
    }
    Ok(offered)
}

/// Answers the one cell of this record's frame a host register may stand for.
///
/// The whole of the reasoning is here rather than in the machine, because a
/// machine emits one step at a time and cannot rewind: whether a cell may be
/// held is a fact about the record as a whole, and it has to be settled
/// before the first instruction of the body is written.
///
/// Four things are asked, and every one of them has to answer yes.
///
/// The address has to be one this walk formed. A frame is opened once, the
/// stack pointer is the one register the opening writes, and an address
/// formed from it and a number is the only way into the frame. [`settles`]
/// answers what that arithmetic leaves in every register at every point every
/// path agrees on, so an access reads the cell exactly where the answer at
/// its own point says so, whatever the register holds elsewhere.
///
/// Which points those are is what `at_cell` carries out, because the point
/// and not the register is what the machine has to recognise: the same
/// register addresses the cell here and something else three steps down.
///
/// Nothing derived from the stack pointer may leave. A frame address that
/// reaches a store's value or any arithmetic beyond the addition that formed
/// it is an address somebody else may hold, and a cell somebody else may
/// reach is a cell a register cannot stand for. Where nothing leaves, the
/// frame this record opened is younger than every pointer that arrived in it,
/// so no access this walk cannot name can reach it.
///
/// A call counts every frame address standing anywhere at all, and not the
/// registers a convention would name. Which registers a callee reads is the
/// convention's answer and this walk does not read conventions:
/// [`Shape::Call`] carries how many arguments a step spells out and a call
/// that spells none would otherwise let every address through. Counting all
/// of them is the answer that is right without knowing the convention, and
/// the cost of it is a body that hands its own frame to a callee and then
/// makes an access this walk cannot place.
///
/// What is *not* asked is whether a promoted access is reachable from a call.
/// The machine writes the cell back before entering one and reads it again
/// after, so a callee that reads the cell reads what the body last wrote and
/// one that writes it is seen; the value crosses a call already. What a call
/// can still do is keep the address, and that is the escape above, not a
/// reachability question. A frame *close* is a different matter and stays: it
/// gives the window back to the guest stack, so a cell reached after one is a
/// cell the record no longer owns.
///
/// What a frame preserves is *not* asked here. A frame that saves registers
/// writes them into a window of its own storage, and where that window sits
/// is the machine's layout and nothing a walk can compute: this one knows the
/// frame's width and the cell's place in it, and neither says which end the
/// preserved bank grows from. So the width and the saved set travel down in
/// [`Promoted`] and the machine answers, which is the same division
/// `at_cell` already draws between what the walk proves and what the machine
/// recognises.
fn promotable(
    bodies: &Bodies,
    plan: &[(u32, Shape)],
    width: usize,
    at_cell: &mut Vec<bool>,
) -> Result<Option<Promoted>> {
    at_cell.clear();
    at_cell.resize(plan.len(), false);
    if width == 0 || width > u32::BITS.to_usize() {
        return Ok(None);
    }

    let mut indices = Vec::with_capacity(plan.len());
    for (index, _) in plan {
        indices.push(*index);
    }

    let mut opened = 0_u32;
    let mut frame_width = NO_FRAME_BYTES;
    let mut frame_bytes = 0_i64;
    let mut preserved = SAVES_NOTHING;
    for (index, shape) in plan.iter() {
        if bodies.steps().get(index.to_usize()).is_none() {
            bail!(InvalidData, "a planned step names nothing in the arena")
        }
        if let Shape::FrameOpen(bytes, saved) = shape {
            opened += 1;
            frame_width = *bytes;
            frame_bytes = i64::from(*bytes);
            preserved = *saved;
        }
    }
    if opened != 1 || frame_bytes <= 0 {
        return Ok(None);
    }

    let mut states = Vec::new();
    let mut visited = Vec::new();
    self::settles(
        bodies,
        plan,
        &indices,
        width,
        frame_bytes,
        &mut states,
        &mut visited,
    )?;

    let mut escaped = false;
    let mut reached: Vec<Reached> = Vec::new();
    let mut alien = false;
    for (position, (index, shape)) in plan.iter().enumerate() {
        if !visited.get(position).copied().unwrap_or(false) {
            continue;
        }
        let Some(step) = bodies.steps().get(index.to_usize()) else {
            bail!(InvalidData, "a planned step names nothing in the arena")
        };
        let Some(known) = states.get(position) else {
            bail!(InvalidData, "a reached position carries no state")
        };
        let read = self::escapes_through(shape, step, width);
        let answer = self::carries(shape, step, frame_bytes, known);

        if matches!(shape, Shape::Load | Shape::Store) {
            let base = step.regs.get(1).copied().unwrap_or_default();
            let inside = known
                .get(usize::from(base))
                .copied()
                .unwrap_or(Known::Nothing);
            let placed = ::polyasm_format::access::access(step.opcode).zip(
                match inside {
                    Known::Stack(offset) => offset.checked_add(step.immediate),
                    _ => None,
                },
            );
            match placed {
                Some((access, begins)) => reached.push(Reached {
                    position,
                    base,
                    displacement: step.immediate,
                    offset: begins,
                    bytes: access.width,
                    writes: !matches!(access.direction, Direction::Read),
                    integer: matches!(
                        access.value,
                        ::polyasm_format::access::Value::Integer { .. }
                    ),
                    signed: matches!(
                        access.value,
                        ::polyasm_format::access::Value::Integer {
                            signed: true
                        }
                    ),
                }),
                None => alien = true,
            }
        }

        for register in 0..width {
            if !matches!(known.get(register), Some(Known::Stack(_))) {
                continue;
            }
            if self::foreign(shape) {
                escaped = true;
                continue;
            }
            let named = u32::try_from_usize(register)
                .is_some_and(|slot| read & (1_u32 << slot) != 0);
            if !named {
                continue;
            }
            let base = matches!(shape, Shape::Load | Shape::Store)
                && step
                    .regs
                    .get(1)
                    .copied()
                    .is_some_and(|slot| usize::from(slot) == register);
            if !base && !matches!(answer, Known::Stack(_)) {
                escaped = true;
            }
        }
    }
    if escaped && alien {
        return Ok(None);
    }

    let Some(candidate) = reached
        .iter()
        .filter(|access| {
            let inside = access.offset >= 0
                && access
                    .offset
                    .checked_add(i64::from(access.bytes))
                    .is_some_and(|ends| ends <= frame_bytes);
            access.integer
                && access.writes
                && inside
                && matches!(access.bytes, 4 | 8)
        })
        .max_by_key(|access| {
            reached
                .iter()
                .filter(|other| other.offset == access.offset)
                .count()
        })
        .copied()
    else {
        return Ok(None);
    };

    let mut bases = 0_u32;
    let mut touches = 0_usize;
    let mut writes = 0_usize;
    let mut positions = Vec::new();
    for access in reached.iter() {
        let overlaps = access.offset
            < candidate.offset + i64::from(candidate.bytes)
            && candidate.offset < access.offset + i64::from(access.bytes);
        if !overlaps {
            continue;
        }
        if access.offset != candidate.offset
            || access.bytes != candidate.bytes
            || access.displacement != candidate.displacement
            || !access.integer
        {
            return Ok(None);
        }
        if access.signed && !access.writes && access.bytes != 8 {
            return Ok(None);
        }
        let Some(named) = u32::try_from(access.base)
            .ok()
            .filter(|register| register.to_usize() < width)
        else {
            return Ok(None);
        };
        bases |= 1_u32 << named;
        touches += 1;
        if access.writes {
            writes += 1;
        }
        positions.push(access.position);
    }
    if touches < 2 || writes == 0 {
        return Ok(None);
    }

    let mut seen = Vec::new();
    let mut sources = Vec::new();
    for (position, (_, shape)) in plan.iter().enumerate() {
        if matches!(shape, Shape::FrameClose(_, _)) {
            sources.push(position);
        }
    }
    if !sources.is_empty() {
        let mut leaving = Vec::new();
        let mut starts = Vec::new();
        for position in sources.iter() {
            self::successors(bodies, plan, &indices, *position, &mut leaving)?;
            for there in leaving.iter() {
                starts.push(*there);
            }
        }
        self::reaches(bodies, plan, &indices, &starts, None, &mut seen)?;
        for position in positions.iter() {
            if seen.get(*position).copied().unwrap_or(true) {
                return Ok(None);
            }
        }
    }

    for position in positions.iter() {
        if let Some(slot) = at_cell.get_mut(*position) {
            *slot = true;
        }
    }
    Ok(Some(Promoted {
        bases,
        displacement: candidate.displacement,
        offset: candidate.offset,
        bytes: candidate.bytes,
        frame: frame_width,
        saved: preserved,
    }))
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<P: Program + ?Sized> Machine<P> for Counting {
    /// No emits, which is what a machine that selects nothing produces.
    ///
    /// A caller sizing a buffer from this lends nothing, which is exactly
    /// right until [`Machine::select`] answers instructions rather than
    /// refusing.
    #[inline]
    fn upper_bound(&self, _program: &P, _record: u32) -> usize {
        0
    }
}
