//! What a body becomes when something emits it for eBPF.
//!
//! Every eBPF instruction is the same sixty-four-bit word, so this machine's
//! arena is an array of [`Insn`] rather than a byte stream, and a branch
//! displacement counts slots rather than bytes. The wide constant load is the
//! one exception and it is spelled as two slots, which is exactly how the
//! kernel reads it.
//!
//! # What eBPF cannot be asked for
//!
//! Three refusals here are not gaps in this crate but properties of the
//! target, and each is stated in [`Machine::capabilities`] before it is met
//! in an emission.
//!
//! A comparison has no instruction: eBPF compares only in a branch, so a
//! directive that wants a comparison in a register becomes a move, a
//! conditional skip and a second move. An arithmetic step reads and writes
//! one register: `dst = dst op src`, never `dst = left op right`, so a
//! three-operand directive whose destination is also its right operand needs
//! a register PolyASM reserves for nobody. And memory is not a window the
//! guest addresses: the frame is five hundred and twelve bytes and everything
//! else needs a pointer the kernel verifier proved, which is a judgement
//! neither this machine nor the trait can make.

use ::polyasm_format::executable::{Opcode, OperandLayout};
use ::polytime_core::{
    Result,
    capability::{Arch, Capabilities, Instructions, Ordering, Windows},
    environment::Environment,
    machine::Machine,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive, U64Primitive, UnsignedPrimitive},
};

use crate::consts::{
    ALU32, ALU64, ATOMIC_CMPXCHG, ATOMIC_FETCH, ATOMIC_XCHG, CALL_PSEUDO,
    FRAME_POINTER, JMP, JMP32, LD, LDX, MODE_ATOMIC, MODE_IMM, MODE_MEM,
    NIBBLE, OP_ADD, OP_AND, OP_ARSH, OP_CALL, OP_DIV, OP_END, OP_EXIT, OP_JA,
    OP_JEQ, OP_JGE, OP_JGT, OP_JLE, OP_JLT, OP_JNE, OP_JSGE, OP_JSGT, OP_JSLE,
    OP_JSLT, OP_LSH, OP_MOD, OP_MOV, OP_MUL, OP_NEG, OP_OR, OP_RSH, OP_SUB,
    OP_XOR, SIGNED, SIZE_B, SIZE_DW, SIZE_H, SIZE_W, SOURCE_IMMEDIATE,
    SOURCE_REGISTER, STX,
};
pub use crate::consts::{CALL_DEPTH_LIMIT, INSTRUCTION_BYTES, MAX_STACK_BYTES};

/// One eBPF instruction word.
///
/// The four fields are the whole encoding, so a caller that wants bytes calls
/// [`Insn::bytes`] and one that wants to assert on what was chosen reads the
/// fields. Keeping them apart is what lets a test say "an unsigned
/// sixty-four-bit divide by a register" rather than "0x3f".
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Insn {
    /// The opcode byte: a class, a source selector, and an operation or a
    /// size and a mode.
    pub opcode: u8,
    /// The destination in the low nibble and the source in the high one.
    pub registers: u8,
    /// The signed displacement, in bytes for an access and in instruction
    /// slots for a transfer.
    pub offset: i16,
    /// The signed immediate, or the low half of a wide constant.
    pub immediate: i32,
}

impl Insn {
    /// The instruction that is all zero, for a slot never written.
    pub const EMPTY: Self = Self {
        opcode: 0,
        registers: 0,
        offset: 0,
        immediate: 0,
    };

    /// Reads one instruction from its four fields.
    #[inline]
    pub const fn new(
        opcode: u8,
        destination: u8,
        source: u8,
        offset: i16,
        immediate: i32,
    ) -> Self {
        Self {
            opcode,
            registers: destination | (source << NIBBLE),
            offset,
            immediate,
        }
    }

    /// Answers this instruction as the eight bytes the kernel reads.
    #[inline]
    pub const fn bytes(&self) -> [u8; INSTRUCTION_BYTES] {
        let offset = self.offset.to_le_bytes();
        let immediate = self.immediate.to_le_bytes();
        [
            self.opcode,
            self.registers,
            offset[0],
            offset[1],
            immediate[0],
            immediate[1],
            immediate[2],
            immediate[3],
        ]
    }

    /// Answers the register this instruction writes.
    #[inline]
    pub const fn destination(&self) -> u8 {
        self.registers & ((1 << NIBBLE) - 1)
    }

    /// Answers the register this instruction reads.
    #[inline]
    pub const fn source(&self) -> u8 {
        self.registers >> NIBBLE
    }
}

/// One transfer whose landing was not known when it was written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fixup {
    /// The slot the transfer occupies.
    pub at: u32,
    /// The directed step the transfer reaches.
    pub step: u32,
}

impl Fixup {
    /// The note a slot holds before anything is written into it.
    ///
    /// Zero in both fields, like [`Relocation::EMPTY`] and [`Opened::EMPTY`]:
    /// the arena is fixed and `fixup_count` says how much of it is live, so a
    /// slot past the count is never read and needs no value that means
    /// "absent". A reserved ordinal here would be one, and it would be read
    /// as a step by anything that ever walked the array rather than the
    /// count.
    pub const EMPTY: Self = Self { at: 0, step: 0 };
}

/// One call whose record this machine cannot place.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// The slot the call occupies.
    pub at: u32,
    /// The record the call enters.
    pub record: u32,
    /// The record the call was written in.
    pub within: u32,
}

impl Relocation {
    /// The note that names nothing.
    pub const EMPTY: Self = Self {
        at: 0,
        record: 0,
        within: 0,
    };
}

/// Where one record's instructions sit in the arena.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The record that was opened.
    pub record: u32,
    /// Index of its first slot.
    pub first: u32,
    /// How many slots it took.
    pub count: u32,
    /// Most bytes of frame it reserved at once.
    pub frame_bytes: u32,
}

impl Opened {
    /// The record that was never opened.
    pub const EMPTY: Self = Self {
        record: 0,
        first: 0,
        count: 0,
        frame_bytes: 0,
    };
}

/// The machine eBPF is.
///
/// `REGISTERS` is the guest file the trait carries; a guest register lands on
/// the eBPF register of the same number, so the file may be no wider than
/// [`FRAME_POINTER`]. Where it is narrower, the register just below the frame
/// pointer is free and this machine uses it as the scratch eBPF's
/// two-operand arithmetic needs.
#[derive(Clone, Debug)]
pub struct BpfMachine<const REGISTERS: usize, const STEPS: usize> {
    options: crate::options::BpfMachineOptions,
    code: [Insn; STEPS],
    /// Where each directed step of the open record landed in the arena.
    ///
    /// `None` until [`BpfMachine::emit_label`] marks the step, because slot
    /// zero is a landing a real step takes -- the first step of every record
    /// takes it -- so a reserved ordinal here would be a landing this machine
    /// could confuse with an unmarked step, and one addition on a target
    /// would turn a real landing into an unmarked one.
    labels: [Option<u32>; STEPS],
    fixups: [Fixup; STEPS],
    relocations: [Relocation; STEPS],
    opened: [Opened; STEPS],
    linear: [u8; 0],
    registers: [u64; REGISTERS],
    written: usize,
    fixup_count: usize,
    relocation_count: usize,
    opened_count: usize,
    steps: u32,
    open: Option<u32>,
    record_slot: usize,
    frame_bytes: u32,
    frame_peak: u32,
}

impl<const REGISTERS: usize, const STEPS: usize> Default
    for BpfMachine<REGISTERS, STEPS>
{
    #[inline]
    fn default() -> Self {
        Self::new(crate::options::BpfMachineOptions::default())
    }
}

impl<const REGISTERS: usize, const STEPS: usize> BpfMachine<REGISTERS, STEPS> {
    /// Reads a machine that spells what `options` asks for.
    #[inline]
    pub const fn new(options: crate::options::BpfMachineOptions) -> Self {
        Self {
            options,
            code: [Insn::EMPTY; STEPS],
            labels: [None; STEPS],
            fixups: [Fixup::EMPTY; STEPS],
            relocations: [Relocation::EMPTY; STEPS],
            opened: [Opened::EMPTY; STEPS],
            linear: [],
            registers: [0; REGISTERS],
            written: 0,
            fixup_count: 0,
            relocation_count: 0,
            opened_count: 0,
            steps: 0,
            open: None,
            record_slot: 0,
            frame_bytes: 0,
            frame_peak: 0,
        }
    }

    /// Answers every instruction written, in the order it was written.
    #[inline]
    pub fn instructions(&self) -> &[Insn] {
        &self.code[..self.written]
    }

    /// Answers every call whose displacement a linker still owes.
    #[inline]
    pub fn relocations(&self) -> &[Relocation] {
        &self.relocations[..self.relocation_count]
    }

    /// Answers every record that was opened, in the order it was opened.
    #[inline]
    pub fn opened(&self) -> &[Opened] {
        &self.opened[..self.opened_count]
    }

    /// Answers one record's instructions.
    #[inline]
    pub fn record(&self, record: u32) -> Option<&[Insn]> {
        let opened = self
            .opened()
            .iter()
            .find(|opened| opened.record == record)?;
        let first = opened.first.to_usize();
        self.instructions()
            .get(first..first + opened.count.to_usize())
    }

    /// Answers the policy this machine spells by.
    #[inline]
    pub const fn options(&self) -> &crate::options::BpfMachineOptions {
        &self.options
    }

    /// Forgets everything written, keeping the policy it was built with.
    pub fn forget(&mut self) {
        self.written = 0;
        self.fixup_count = 0;
        self.relocation_count = 0;
        self.opened_count = 0;
        self.steps = 0;
        self.open = None;
        self.record_slot = 0;
        self.frame_bytes = 0;
        self.frame_peak = 0;
    }

    /// The eBPF register a directive may use when it needs a third one.
    ///
    /// eBPF arithmetic reads and writes one register, so a three-operand
    /// directive whose destination is also its right operand has nowhere to
    /// stage the left one. Where the guest file is narrower than the machine,
    /// the register below the frame pointer is unclaimed and serves; where it
    /// is not, there is no answer and the directive is refused rather than
    /// mis-spelled.
    #[inline]
    const fn scratch(&self) -> Option<u8> {
        if REGISTERS < FRAME_POINTER.to_usize() {
            Some(FRAME_POINTER - 1)
        } else {
            None
        }
    }

    /// Refuses a guest register eBPF has nowhere to put.
    fn holds(&self, register: u8) -> Result<u8> {
        if register.to_usize() >= REGISTERS {
            bail!(
                InvalidInput,
                "a directive names guest register {register}, past a file of \
                 {REGISTERS}"
            )
        }
        if register >= FRAME_POINTER {
            bail!(
                InvalidInput,
                "eBPF register {register} is the frame pointer and is not \
                 writable"
            )
        }
        Ok(register)
    }

    fn named(&self, operation: u32) -> Result<Opcode> {
        let Ok(tag) = u16::try_from(operation) else {
            bail!(InvalidInput, "a directive names no PolyASM opcode")
        };
        let Some(opcode) = Opcode::from_tag(tag) else {
            bail!(
                InvalidInput,
                "a directive names opcode {tag}, which PolyASM does not carry"
            )
        };
        Ok(opcode)
    }

    /// Writes one instruction and answers the slot it took.
    fn write(&mut self, insn: Insn) -> Result<u32> {
        if self.open.is_none() {
            bail!(InvalidInput, "a directive arrived with no record open")
        }
        if self.written == STEPS {
            bail!(OutOfMemory, "this machine holds no further instruction")
        }
        if self.written >= self.options.instruction_limit.to_usize() {
            bail!(
                OutOfMemory,
                "this program passed the verifier's limit of {} instructions",
                self.options.instruction_limit
            )
        }
        let Some(at) = u32::try_from_usize(self.written) else {
            bail!(OutOfMemory, "this machine wrote past what a step can count")
        };
        self.code[self.written] = insn;
        self.written += 1;
        Ok(at)
    }

    /// Counts one directed step, which is what a transfer's ordinal indexes.
    #[inline]
    fn stepped(&mut self) -> Result<()> {
        let Some(next) = self.steps.checked_add(1) else {
            bail!(OutOfMemory, "a record carries more steps than an ordinal")
        };
        self.steps = next;
        Ok(())
    }

    fn note(&mut self, at: u32, step: u32) -> Result<()> {
        if self.fixup_count == STEPS {
            bail!(OutOfMemory, "this machine holds no further transfer")
        }
        self.fixups[self.fixup_count] = Fixup { at, step };
        self.fixup_count += 1;
        Ok(())
    }

    fn relocate(&mut self, at: u32, record: u32) -> Result<()> {
        let Some(within) = self.open else {
            bail!(InvalidInput, "a call arrived with no record open")
        };
        if self.relocation_count == STEPS {
            bail!(OutOfMemory, "this machine holds no further call")
        }
        self.relocations[self.relocation_count] =
            Relocation { at, record, within };
        self.relocation_count += 1;
        Ok(())
    }

    fn displacement(&self, offset: i64) -> Result<i16> {
        let Ok(displacement) = i16::try_from(offset) else {
            bail!(
                InvalidInput,
                "eBPF displaces an access by a signed halfword and was given \
                 {offset}"
            )
        };
        Ok(displacement)
    }

    fn narrow(&self, immediate: i64) -> Result<i32> {
        let Ok(narrow) = i32::try_from(immediate) else {
            bail!(
                InvalidInput,
                "eBPF carries a signed word immediate and was given \
                 {immediate}"
            )
        };
        Ok(narrow)
    }

    /// Moves one register into another, unless they are already the same.
    fn stage(&mut self, into: u8, from: u8) -> Result<()> {
        if into == from {
            return Ok(());
        }
        self.write(Insn::new(
            ALU64 | OP_MOV | SOURCE_REGISTER,
            into,
            from,
            0,
            0,
        ))?;
        Ok(())
    }

    /// Answers the class, operation and modifier one arithmetic opcode
    /// lands on.
    ///
    /// The modifier is the instruction's own offset field, which every
    /// arithmetic step leaves at zero except the signed divide and the signed
    /// remainder: those are the unsigned opcodes with the offset set to one,
    /// which is how the newer instruction set spells them without spending a
    /// second opcode byte.
    fn arithmetic(&self, opcode: Opcode) -> Result<(u8, u8, i16)> {
        let answer = match opcode {
            Opcode::Xadd32 | Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
                (ALU32, OP_ADD, 0)
            }
            Opcode::Xadd64 | Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
                (ALU64, OP_ADD, 0)
            }
            Opcode::Xsub32 | Opcode::Xsub32U8 | Opcode::Xsub32U32 => {
                (ALU32, OP_SUB, 0)
            }
            Opcode::Xsub64 | Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
                (ALU64, OP_SUB, 0)
            }
            Opcode::XMul32 | Opcode::Xmul32S8 | Opcode::Xmul32S32 => {
                (ALU32, OP_MUL, 0)
            }
            Opcode::XMul64 | Opcode::Xmul64S8 | Opcode::Xmul64S32 => {
                (ALU64, OP_MUL, 0)
            }
            Opcode::XBand32 | Opcode::Xband32S8 | Opcode::Xband32S32 => {
                (ALU32, OP_AND, 0)
            }
            Opcode::XBand64 | Opcode::Xband64S8 | Opcode::Xband64S32 => {
                (ALU64, OP_AND, 0)
            }
            Opcode::XBor32 | Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
                (ALU32, OP_OR, 0)
            }
            Opcode::XBor64 | Opcode::Xbor64S8 | Opcode::Xbor64S32 => {
                (ALU64, OP_OR, 0)
            }
            Opcode::XBxor32 | Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => {
                (ALU32, OP_XOR, 0)
            }
            Opcode::XBxor64 | Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => {
                (ALU64, OP_XOR, 0)
            }
            Opcode::Xshl32 | Opcode::Xshl32U6 => (ALU32, OP_LSH, 0),
            Opcode::Xshl64 | Opcode::Xshl64U6 => (ALU64, OP_LSH, 0),
            Opcode::Xshr32U | Opcode::Xshr32UU6 => (ALU32, OP_RSH, 0),
            Opcode::Xshr64U | Opcode::Xshr64UU6 => (ALU64, OP_RSH, 0),
            Opcode::Xshr32S | Opcode::Xshr32SU6 => (ALU32, OP_ARSH, 0),
            Opcode::Xshr64S | Opcode::Xshr64SU6 => (ALU64, OP_ARSH, 0),
            Opcode::XDiv32U => (ALU32, OP_DIV, 0),
            Opcode::XDiv64U => (ALU64, OP_DIV, 0),
            Opcode::XRem32U => (ALU32, OP_MOD, 0),
            Opcode::XRem64U => (ALU64, OP_MOD, 0),
            Opcode::XDiv32S
            | Opcode::XDiv64S
            | Opcode::XRem32S
            | Opcode::XRem64S => {
                if !self.options.signed_division {
                    bail!(
                        Unsupported,
                        "eBPF has no signed divide, so {opcode:?} cannot be \
                         spelled"
                    )
                }
                match opcode {
                    Opcode::XDiv32S => (ALU32, OP_DIV, SIGNED),
                    Opcode::XDiv64S => (ALU64, OP_DIV, SIGNED),
                    Opcode::XRem32S => (ALU32, OP_MOD, SIGNED),
                    _ => (ALU64, OP_MOD, SIGNED),
                }
            }
            _ => bail!(
                Unsupported,
                "{opcode:?} is not an arithmetic step eBPF spells"
            ),
        };
        Ok(answer)
    }

    /// Whether an arithmetic operation may read its operands either way round.
    #[inline]
    const fn commutes(operation: u8) -> bool {
        matches!(operation, OP_ADD | OP_MUL | OP_AND | OP_OR | OP_XOR)
    }

    /// Answers the class and transfer one comparison opcode lands on.
    fn comparison(&self, opcode: Opcode) -> Option<(u8, u8)> {
        let answer = match opcode {
            Opcode::Xeq64 => (JMP, OP_JEQ),
            Opcode::Xneq64 => (JMP, OP_JNE),
            Opcode::Xslt64 => (JMP, OP_JSLT),
            Opcode::Xslteq64 => (JMP, OP_JSLE),
            Opcode::Xult64 => (JMP, OP_JLT),
            Opcode::Xulteq64 => (JMP, OP_JLE),
            Opcode::Xeq32 => (JMP32, OP_JEQ),
            Opcode::Xneq32 => (JMP32, OP_JNE),
            Opcode::Xslt32 => (JMP32, OP_JSLT),
            Opcode::Xslteq32 => (JMP32, OP_JSLE),
            Opcode::Xult32 => (JMP32, OP_JLT),
            Opcode::Xulteq32 => (JMP32, OP_JLE),
            _ => return None,
        };
        Some(answer)
    }

    /// Answers the class and transfer one branch opcode lands on.
    ///
    /// The third field says whether the comparison reads the instruction's
    /// own immediate rather than a second register, which is what tells
    /// [`Machine::emit_branch`] which of the two operands it was handed is
    /// live.
    fn transfer(&self, opcode: Opcode) -> Result<(u8, u8, bool)> {
        let answer = match opcode {
            Opcode::BrIf => (JMP, OP_JNE, true),
            Opcode::BrIfNot => (JMP, OP_JEQ, true),
            Opcode::BrIfXeq32 => (JMP32, OP_JEQ, false),
            Opcode::BrIfXneq32 => (JMP32, OP_JNE, false),
            Opcode::BrIfXslt32 => (JMP32, OP_JSLT, false),
            Opcode::BrIfXslteq32 => (JMP32, OP_JSLE, false),
            Opcode::BrIfXult32 => (JMP32, OP_JLT, false),
            Opcode::BrIfXulteq32 => (JMP32, OP_JLE, false),
            Opcode::BrIfXeq64 => (JMP, OP_JEQ, false),
            Opcode::BrIfXneq64 => (JMP, OP_JNE, false),
            Opcode::BrIfXslt64 => (JMP, OP_JSLT, false),
            Opcode::BrIfXslteq64 => (JMP, OP_JSLE, false),
            Opcode::BrIfXult64 => (JMP, OP_JLT, false),
            Opcode::BrIfXulteq64 => (JMP, OP_JLE, false),
            Opcode::BrIfXeq32I8 | Opcode::BrIfXeq32I32 => (JMP32, OP_JEQ, true),
            Opcode::BrIfXneq32I8 | Opcode::BrIfXneq32I32 => {
                (JMP32, OP_JNE, true)
            }
            Opcode::BrIfXslt32I8 | Opcode::BrIfXslt32I32 => {
                (JMP32, OP_JSLT, true)
            }
            Opcode::BrIfXsgt32I8 | Opcode::BrIfXsgt32I32 => {
                (JMP32, OP_JSGT, true)
            }
            Opcode::BrIfXslteq32I8 | Opcode::BrIfXslteq32I32 => {
                (JMP32, OP_JSLE, true)
            }
            Opcode::BrIfXsgteq32I8 | Opcode::BrIfXsgteq32I32 => {
                (JMP32, OP_JSGE, true)
            }
            Opcode::BrIfXult32U8 | Opcode::BrIfXult32U32 => {
                (JMP32, OP_JLT, true)
            }
            Opcode::BrIfXugt32U8 | Opcode::BrIfXugt32U32 => {
                (JMP32, OP_JGT, true)
            }
            Opcode::BrIfXulteq32U8 | Opcode::BrIfXulteq32U32 => {
                (JMP32, OP_JLE, true)
            }
            Opcode::BrIfXugteq32U8 | Opcode::BrIfXugteq32U32 => {
                (JMP32, OP_JGE, true)
            }
            Opcode::BrIfXeq64I8 | Opcode::BrIfXeq64I32 => (JMP, OP_JEQ, true),
            Opcode::BrIfXneq64I8 | Opcode::BrIfXneq64I32 => (JMP, OP_JNE, true),
            Opcode::BrIfXslt64I8 | Opcode::BrIfXslt64I32 => {
                (JMP, OP_JSLT, true)
            }
            Opcode::BrIfXsgt64I8 | Opcode::BrIfXsgt64I32 => {
                (JMP, OP_JSGT, true)
            }
            Opcode::BrIfXslteq64I8 | Opcode::BrIfXslteq64I32 => {
                (JMP, OP_JSLE, true)
            }
            Opcode::BrIfXsgteq64I8 | Opcode::BrIfXsgteq64I32 => {
                (JMP, OP_JSGE, true)
            }
            Opcode::BrIfXult64U8 | Opcode::BrIfXult64U32 => (JMP, OP_JLT, true),
            Opcode::BrIfXugt64U8 | Opcode::BrIfXugt64U32 => (JMP, OP_JGT, true),
            Opcode::BrIfXulteq64U8 | Opcode::BrIfXulteq64U32 => {
                (JMP, OP_JLE, true)
            }
            Opcode::BrIfXugteq64U8 | Opcode::BrIfXugteq64U32 => {
                (JMP, OP_JGE, true)
            }
            _ => bail!(Unsupported, "{opcode:?} is not a transfer eBPF spells"),
        };
        Ok(answer)
    }

    /// Answers the access size and signedness one memory opcode names.
    fn access(&self, opcode: Opcode) -> Result<(u8, bool)> {
        let answer = match opcode {
            Opcode::XLoad8U32O32 | Opcode::XStore8O32 => (SIZE_B, false),
            Opcode::XLoad8S32O32 => (SIZE_B, true),
            Opcode::XLoad16LeU32O32 | Opcode::XStore16LeO32 => (SIZE_H, false),
            Opcode::XLoad16LeS32O32 => (SIZE_H, true),
            Opcode::XLoad32LeO32 | Opcode::XStore32LeO32 => (SIZE_W, false),
            Opcode::XLoad64LeO32 | Opcode::XStore64LeO32 => (SIZE_DW, false),
            _ => bail!(
                Unsupported,
                "{opcode:?} is not an access eBPF spells: it has one plain \
                 addressing mode and no big-endian access at all"
            ),
        };
        Ok(answer)
    }

    /// Widens a narrow value in place by shifting it up and back down.
    ///
    /// eBPF has no sign-extending load and no sign-extending move below the
    /// newer instruction set, so the two shifts are what a sign extension
    /// costs here. It is written as its own step so that every site that
    /// needs one spells it the same way.
    fn sign_extend(&mut self, register: u8, bits: i32) -> Result<()> {
        let shift = 64 - bits;
        self.write(Insn::new(
            ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            register,
            0,
            0,
            shift,
        ))?;
        self.write(Insn::new(
            ALU64 | OP_ARSH | SOURCE_IMMEDIATE,
            register,
            0,
            0,
            shift,
        ))?;
        Ok(())
    }
}

impl<const REGISTERS: usize, const STEPS: usize> Environment
    for BpfMachine<REGISTERS, STEPS>
{
    /// Answers what eBPF genuinely cannot do, rather than what is convenient.
    ///
    /// Six answers here are refusals and each is a property of the target.
    /// There is no vector unit and no floating step at all. There is no bulk
    /// memory instruction. There is no signed divide, so `integer_divide`
    /// answers `false` unless a caller has explicitly said its kernel carries
    /// the newer instruction set. There is no heap: a program runs in what it
    /// was given. There are no pages, so a heap could not be grown even if
    /// one existed. And there is no linear window: `linear_bytes` is zero
    /// because the only memory an eBPF program addresses without a
    /// verifier-proven pointer is its own five-hundred-and-twelve-byte frame,
    /// which is what `stack_bytes` states.
    ///
    /// The pointer is thirty-two bits behind a sixty-four-bit word, which is
    /// [`Arch::Bpf`]'s own answer and is why the two fields differ.
    ///
    /// The two verifier limits are stated here as well. A body past the
    /// instruction budget and a body whose loops nothing bounded are both
    /// refused by the loader, and a placement that could not read either
    /// would send them anyway -- so both are answers this machine gives
    /// before a record is walked rather than refusals it discovers after.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            arch: Arch::Bpf,
            bounded_loops: crate::consts::BOUNDED_LOOPS,
            held_registers: u32::from(FRAME_POINTER),
            instruction_limit: Some(self.options.instruction_limit),
            instructions: Instructions {
                fused_branch: true,
                fold_immediate: true,
                integer_divide: self.options.signed_division,
                ..Instructions::default()
            },
            ordering: Ordering::Sequential,
            windows: Windows {
                linear_bytes: 0,
                stack_base: 0,
                stack_bytes: u64::from(self.options.stack_bytes),
                read_only_bytes: 0,
                max_access_bytes: {
                    // SAFETY: the widest access eBPF builds a test at is one
                    // register, and `size_of::<u64>()` is eight.
                    unsafe {
                        u32::from_usize_unchecked(::core::mem::size_of::<u64>())
                    }
                },
                call_depth_limit: CALL_DEPTH_LIMIT,
            },
            ..Capabilities::BPF
        }
    }

    /// Answers no linear memory, because eBPF addresses none.
    ///
    /// A program reaches its own frame and whatever pointer the kernel handed
    /// it, and neither is a window a caller can lend. Answering an empty
    /// slice is the honest form of that: nothing here is addressable from
    /// outside.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Refuses to run what it wrote.
    ///
    /// An eBPF program runs inside a kernel, reached by loading it and
    /// attaching it to a hook. That is a host service and not an emission, so
    /// it is not this machine's to answer.
    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "this machine emits eBPF and does not load or attach it"
        )
    }

    /// Refuses a host call, for the same reason it refuses to run.
    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        bail!(
            Unsupported,
            "this machine emits eBPF and serves no host call"
        )
    }
}

impl<const REGISTERS: usize, const STEPS: usize> Machine
    for BpfMachine<REGISTERS, STEPS>
{
    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "ebpf_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one was already open")
        }
        if self.opened_count == STEPS {
            bail!(OutOfMemory, "this machine holds no further record")
        }
        if REGISTERS > FRAME_POINTER.to_usize() {
            bail!(
                InvalidInput,
                "eBPF holds {FRAME_POINTER} writable registers and was asked \
                 for a guest file of {REGISTERS}"
            )
        }
        self.open = Some(record);
        self.record_slot = self.written;
        self.fixup_count = 0;
        self.steps = 0;
        self.frame_bytes = 0;
        self.frame_peak = 0;
        self.labels = [None; STEPS];
        Ok(())
    }

    /// Writes every displacement the record now knows and answers its bytes.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "ebpf_close",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a record closed with none open")
        };
        for index in 0..self.fixup_count {
            let fixup = self.fixups[index];
            let Some(landing) =
                self.labels.get(fixup.step.to_usize()).copied().flatten()
            else {
                bail!(
                    InvalidData,
                    "a transfer reaches step {}, which was never marked",
                    fixup.step
                )
            };
            let distance = i64::from(landing) - i64::from(fixup.at) - 1;
            let Ok(distance) = i16::try_from(distance) else {
                bail!(
                    InvalidData,
                    "a transfer reaches further than eBPF's signed halfword \
                     displacement spells"
                )
            };
            self.code[fixup.at.to_usize()].offset = distance;
        }
        let (Some(count), Some(first)) = (
            self.written
                .checked_sub(self.record_slot)
                .and_then(u32::try_from_usize),
            u32::try_from_usize(self.record_slot),
        ) else {
            bail!(OutOfMemory, "this machine wrote past what a step can count")
        };
        self.opened[self.opened_count] = Opened {
            record,
            first,
            count,
            frame_bytes: self.frame_peak,
        };
        self.opened_count += 1;
        self.fixup_count = 0;
        Ok(count.to_usize() * INSTRUCTION_BYTES)
    }

    /// Writes a constant as a move where it fits and as a wide load where not.
    ///
    /// eBPF's immediate is a signed word, so any value that survives the
    /// round trip through `i32` is one instruction and everything else is the
    /// two-slot `lddw`. That is the whole of the choice, and it is made on
    /// the value rather than on a policy because there is no third spelling
    /// to prefer.
    fn emit_const(&mut self, register: u8, value: u64) -> Result<()> {
        let register = self.holds(register)?;
        let signed = value.to_i64();
        if let Ok(narrow) = i32::try_from(signed) {
            self.write(Insn::new(
                ALU64 | OP_MOV | SOURCE_IMMEDIATE,
                register,
                0,
                0,
                narrow,
            ))?;
            return self.stepped();
        }
        // SAFETY: masking a `u64` to the low `u32::BITS` bits, and
        // shifting one right by `u32::BITS`, each leave a value below
        // `2^32`, so each half is a `u32` exactly.
        let (low, high) = unsafe {
            (
                u32::from_usize_unchecked(
                    (value & u64::from(u32::MAX)).to_usize(),
                )
                .to_signed(),
                u32::from_usize_unchecked((value >> u32::BITS).to_usize())
                    .to_signed(),
            )
        };
        self.write(Insn::new(LD | MODE_IMM | SIZE_DW, register, 0, 0, low))?;
        self.write(Insn::new(0, 0, 0, 0, high))?;
        self.stepped()
    }

    fn emit_move(&mut self, into: u8, from: u8) -> Result<()> {
        let into = self.holds(into)?;
        let from = self.holds(from)?;
        self.write(Insn::new(
            ALU64 | OP_MOV | SOURCE_REGISTER,
            into,
            from,
            0,
            0,
        ))?;
        self.stepped()
    }

    /// Writes a three-operand step as the two-operand run eBPF has.
    ///
    /// `dst = dst op src` is the only arithmetic form, so a directive is one
    /// instruction where the destination is already the left operand, two
    /// where it is neither operand, and either two or a refusal where it is
    /// the right one: a commuting operation reads them the other way round,
    /// and everything else needs a register to stage the left operand in.
    ///
    /// A comparison is not arithmetic here at all. eBPF compares only inside
    /// a branch, so `Xeq64` and its kin become a move of one, a conditional
    /// skip and a move of zero.
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        let into = self.holds(into)?;
        let left = self.holds(left)?;
        let right = self.holds(right)?;
        if let Some((class, transfer)) = self.comparison(opcode) {
            if !self.options.synthesise_compares {
                bail!(
                    Unsupported,
                    "eBPF compares only in a branch, so {opcode:?} has no \
                     instruction"
                )
            }
            if into == left || into == right {
                bail!(
                    InvalidInput,
                    "a comparison writing one of its own operands cannot be \
                     staged, and eBPF reserves no register for it"
                )
            }
            self.write(Insn::new(
                ALU64 | OP_MOV | SOURCE_IMMEDIATE,
                into,
                0,
                0,
                1,
            ))?;
            self.write(Insn::new(
                class | transfer | SOURCE_REGISTER,
                left,
                right,
                1,
                0,
            ))?;
            self.write(Insn::new(
                ALU64 | OP_MOV | SOURCE_IMMEDIATE,
                into,
                0,
                0,
                0,
            ))?;
            return self.stepped();
        }
        let (class, operation, modifier) = self.arithmetic(opcode)?;
        let source = if into == right && left != right {
            if Self::commutes(operation) {
                left
            } else {
                let Some(scratch) = self.scratch() else {
                    bail!(
                        Unsupported,
                        "{opcode:?} writes its own right operand and eBPF \
                         reserves no register to stage the left one in"
                    )
                };
                self.stage(scratch, left)?;
                self.write(Insn::new(
                    class | operation | SOURCE_REGISTER,
                    scratch,
                    right,
                    modifier,
                    0,
                ))?;
                self.stage(into, scratch)?;
                return self.stepped();
            }
        } else {
            self.stage(into, left)?;
            right
        };
        self.write(Insn::new(
            class | operation | SOURCE_REGISTER,
            into,
            source,
            modifier,
            0,
        ))?;
        self.stepped()
    }

    /// Folds an immediate into the instruction that carries one.
    ///
    /// eBPF's arithmetic is two-operand here as well, so the destination is
    /// staged first where it is not already the left operand. Nothing is
    /// declined: [`Machine::capabilities`] already said this machine folds.
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        let into = self.holds(into)?;
        let left = self.holds(left)?;
        let (class, operation, modifier) = self.arithmetic(opcode)?;
        let immediate = self.narrow(immediate)?;
        self.stage(into, left)?;
        self.write(Insn::new(
            class | operation | SOURCE_IMMEDIATE,
            into,
            0,
            modifier,
            immediate,
        ))?;
        self.stepped()
    }

    /// Writes a load, widening it afterwards where the tag asked for a sign.
    ///
    /// Every eBPF load zero-extends, so a signed narrow load is the load and
    /// the two shifts that follow it. The tag says which, so the machine
    /// never guesses.
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        let into = self.holds(into)?;
        let base = self.holds(base)?;
        let (size, signed) = self.access(opcode)?;
        let displacement = self.displacement(offset)?;
        self.write(Insn::new(
            LDX | MODE_MEM | size,
            into,
            base,
            displacement,
            0,
        ))?;
        if signed {
            let bits = match size {
                SIZE_B => 8,
                SIZE_H => 16,
                _ => 32,
            };
            self.sign_extend(into, bits)?;
        }
        self.stepped()
    }

    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        let from = self.holds(from)?;
        let base = self.holds(base)?;
        let (size, _) = self.access(opcode)?;
        let displacement = self.displacement(offset)?;
        self.write(Insn::new(
            STX | MODE_MEM | size,
            base,
            from,
            displacement,
            0,
        ))?;
        self.stepped()
    }

    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        let at = self.write(Insn::new(JMP | OP_JA, 0, 0, 0, 0))?;
        self.note(at, target)?;
        self.stepped()
    }

    /// Writes a fused compare and branch, which is what eBPF has.
    ///
    /// The tag carries the comparison and says whether the second operand is
    /// a register or the instruction's own immediate, so nothing is
    /// materialised first.
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        let left = self.holds(left)?;
        let (class, transfer, folded) = self.transfer(opcode)?;
        let at = if folded {
            let immediate = self.narrow(immediate)?;
            self.write(Insn::new(
                class | transfer | SOURCE_IMMEDIATE,
                left,
                0,
                0,
                immediate,
            ))?
        } else {
            let right = self.holds(right)?;
            self.write(Insn::new(
                class | transfer | SOURCE_REGISTER,
                left,
                right,
                0,
                0,
            ))?
        };
        self.note(at, target)?;
        self.stepped()
    }

    /// Marks where the step a transfer names will be fetched.
    fn emit_label(&mut self, step: u32) -> Result<()> {
        if self.open.is_none() {
            bail!(InvalidInput, "a label arrived with no record open")
        }
        if step != self.steps {
            bail!(
                InvalidInput,
                "a label names step {step} while standing before step {}",
                self.steps
            )
        }
        let Some(slot) = self.labels.get_mut(step.to_usize()) else {
            bail!(OutOfMemory, "this machine holds no further landing")
        };
        let Some(at) = u32::try_from_usize(self.written) else {
            bail!(OutOfMemory, "this machine wrote past what a step can count")
        };
        *slot = Some(at);
        Ok(())
    }

    /// Reads the frame pointer, which eBPF holds in one fixed register.
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        let into = self.holds(into)?;
        self.write(Insn::new(
            ALU64 | OP_MOV | SOURCE_REGISTER,
            into,
            FRAME_POINTER,
            0,
            0,
        ))?;
        self.stepped()
    }

    /// Writes a call and leaves its displacement to a linker.
    fn emit_call(&mut self, record: u32) -> Result<()> {
        let at = self.write(Insn::new(JMP | OP_CALL, 0, CALL_PSEUDO, 0, 0))?;
        self.relocate(at, record)?;
        self.stepped()
    }

    /// Refuses an indirect call, because eBPF has none.
    ///
    /// A program reaches another program only through a tail call into a
    /// program array, which replaces the caller rather than returning to it,
    /// and which is a helper call and not a transfer. There is no spelling of
    /// "enter whatever record this register names" at all.
    #[inline]
    fn emit_call_indirect(&mut self, _register: u8) -> Result<()> {
        bail!(
            Unsupported,
            "eBPF has no indirect call: a tail call replaces the caller and \
             never returns to it"
        )
    }

    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        let Ok(ordinal) = i32::try_from(ordinal) else {
            bail!(
                InvalidInput,
                "eBPF names a helper in a signed word and was given {ordinal}"
            )
        };
        self.write(Insn::new(JMP | OP_CALL, 0, 0, 0, ordinal))?;
        self.stepped()
    }

    /// Accounts for a frame reservation without writing an instruction.
    ///
    /// eBPF has no stack pointer a program may move. The frame is a fixed
    /// window the verifier sizes from the offsets the program actually names,
    /// so a reservation is a fact to be checked against the ceiling rather
    /// than an instruction to be written. A directive asking for more than
    /// the window holds is refused here, where the refusal can say the
    /// number, rather than by a loader that would only say no.
    fn emit_frame_open(&mut self, bytes: u32) -> Result<()> {
        let Some(reserved) = self.frame_bytes.checked_add(bytes) else {
            bail!(InvalidInput, "a frame reservation outran its own counter")
        };
        if reserved > self.options.stack_bytes {
            bail!(
                Unsupported,
                "eBPF holds a frame of {} bytes and this record asked for {}",
                self.options.stack_bytes,
                reserved
            )
        }
        self.frame_bytes = reserved;
        if reserved > self.frame_peak {
            self.frame_peak = reserved;
        }
        self.stepped()
    }

    fn emit_frame_close(&mut self, bytes: u32) -> Result<()> {
        let Some(reserved) = self.frame_bytes.checked_sub(bytes) else {
            bail!(
                InvalidInput,
                "a frame closed by {bytes} bytes, more than it had open"
            )
        };
        self.frame_bytes = reserved;
        self.stepped()
    }

    /// Writes a widening, a negation or a byte swap as eBPF spells it.
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        let opcode = self.named(operation)?;
        let into = self.holds(into)?;
        let from = self.holds(from)?;
        match opcode {
            Opcode::Zext8 | Opcode::Zext16 => {
                let mask = if opcode == Opcode::Zext8 {
                    0xff
                } else {
                    0xffff
                };
                self.stage(into, from)?;
                self.write(Insn::new(
                    ALU64 | OP_AND | SOURCE_IMMEDIATE,
                    into,
                    0,
                    0,
                    mask,
                ))?;
            }
            Opcode::Zext32 => {
                self.write(Insn::new(
                    ALU32 | OP_MOV | SOURCE_REGISTER,
                    into,
                    from,
                    0,
                    0,
                ))?;
            }
            Opcode::Sext8 | Opcode::Sext16 | Opcode::Sext32 => {
                let bits = match opcode {
                    Opcode::Sext8 => 8,
                    Opcode::Sext16 => 16,
                    _ => 32,
                };
                self.stage(into, from)?;
                self.sign_extend(into, bits)?;
            }
            Opcode::Xneg32 | Opcode::Xneg64 => {
                let class = if opcode == Opcode::Xneg32 {
                    ALU32
                } else {
                    ALU64
                };
                self.stage(into, from)?;
                self.write(Insn::new(
                    class | OP_NEG | SOURCE_IMMEDIATE,
                    into,
                    0,
                    0,
                    0,
                ))?;
            }
            Opcode::XBnot32 | Opcode::XBnot64 => {
                let class = if opcode == Opcode::XBnot32 {
                    ALU32
                } else {
                    ALU64
                };
                self.stage(into, from)?;
                self.write(Insn::new(
                    class | OP_XOR | SOURCE_IMMEDIATE,
                    into,
                    0,
                    0,
                    -1,
                ))?;
            }
            Opcode::Bswap32 | Opcode::Bswap64 => {
                let bits = if opcode == Opcode::Bswap32 { 32 } else { 64 };
                self.stage(into, from)?;
                self.write(Insn::new(
                    ALU32 | OP_END | SOURCE_REGISTER,
                    into,
                    0,
                    0,
                    bits,
                ))?;
            }
            _ => bail!(
                Unsupported,
                "{opcode:?} is not a one-operand step eBPF spells"
            ),
        }
        self.stepped()
    }

    /// Refuses a bulk step, because eBPF names no instruction for one.
    ///
    /// There is no copy, fill or compare in the instruction set. A program
    /// that moves a run of bytes either writes the loop -- which the verifier
    /// then has to prove terminates -- or calls a kernel helper, and which of
    /// those is right is a decision about the hook the program attaches to
    /// rather than about the instruction set. This machine says so through
    /// [`Machine::capabilities`] and refuses here.
    #[inline]
    fn emit_memory(
        &mut self,
        helper: u32,
        _destination: u8,
        _source: u8,
        _count: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "eBPF spells no bulk step, so helper {helper} is a loop or a \
             kernel helper and neither is this machine's to choose"
        )
    }

    /// Declines every constant-length copy, having no copy to expand.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _bytes: u64,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Refuses a vector step, because eBPF has no vector unit.
    #[inline]
    fn emit_vector(
        &mut self,
        operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "eBPF has no vector unit, so opcode {operation} cannot be spelled"
        )
    }

    /// Writes an atomic as the one read-modify-write class eBPF has.
    ///
    /// Which atomic it is lives in the immediate rather than in the opcode,
    /// and whether the old value is answered is one bit of that immediate. So
    /// a PolyASM atomic naming a destination carries the fetch bit and one
    /// naming none does not. The four operations eBPF spells are add, and, or
    /// and xor, plus exchange and compare-and-swap; the rest -- subtract,
    /// nand, the minima and the maxima -- have no instruction and are refused
    /// rather than expanded, because expanding one without a lock would not
    /// be atomic.
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        operand: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        if !matches!(opcode.operand_layout(), OperandLayout::Atomic) {
            bail!(
                Unsupported,
                "{opcode:?} is not an atomic step this machine writes"
            )
        }
        if opcode == Opcode::AtomicFence {
            bail!(
                Unsupported,
                "eBPF has no fence instruction: every atomic it spells is \
                 already ordered"
            )
        }
        let Some(atomic) =
            ::polyasm_format::executable::AtomicOperation::from_opcode(opcode)
        else {
            bail!(Unsupported, "{opcode:?} names no atomic operation")
        };
        use ::polyasm_format::executable::AtomicOperation;
        let mut immediate = match atomic {
            AtomicOperation::Add => i32::from(OP_ADD),
            AtomicOperation::And => i32::from(OP_AND),
            AtomicOperation::Or => i32::from(OP_OR),
            AtomicOperation::Xor => i32::from(OP_XOR),
            AtomicOperation::Exchange => ATOMIC_XCHG,
            AtomicOperation::CompareAndSwap => ATOMIC_CMPXCHG,
            _ => bail!(
                Unsupported,
                "eBPF has no atomic {atomic:?}, and expanding one would not \
                 be atomic"
            ),
        };
        let base = self.holds(base)?;
        let operand = self.holds(operand)?;
        if atomic.names_destination()
            && !matches!(
                atomic,
                AtomicOperation::Exchange | AtomicOperation::CompareAndSwap
            )
        {
            let into = self.holds(into)?;
            if into != operand {
                bail!(
                    InvalidInput,
                    "an eBPF fetching atomic answers into the register it \
                     was given, so its destination and its operand are one"
                )
            }
            immediate |= ATOMIC_FETCH;
        }
        self.write(Insn::new(
            STX | MODE_ATOMIC | SIZE_DW,
            base,
            operand,
            0,
            immediate,
        ))?;
        self.stepped()
    }

    /// Writes a refusal as the only refusal eBPF has: a status and an exit.
    ///
    /// There is no trap instruction. A program that must not continue answers
    /// and leaves, so the kind the guard decided on becomes the status the
    /// program answers. The program counter it stood at has nowhere to go and
    /// is dropped, which is a loss the trait cannot express.
    fn emit_trap(&mut self, kind: u32, _pc: u32) -> Result<()> {
        let Ok(kind) = i32::try_from(kind) else {
            bail!(
                InvalidInput,
                "eBPF answers a status in a signed word and was given {kind}"
            )
        };
        self.write(Insn::new(
            ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            0,
            0,
            0,
            kind,
        ))?;
        self.write(Insn::new(JMP | OP_EXIT, 0, 0, 0, 0))?;
        self.stepped()
    }

    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.write(Insn::new(JMP | OP_EXIT, 0, 0, 0, 0))?;
        self.stepped()
    }
}
