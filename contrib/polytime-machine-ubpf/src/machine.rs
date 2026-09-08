//! The machine userspace BPF is.
//!
//! It is one instruction set and two machines. This machine lowers every typed
//! opcode directly into its own arena using the eBPF vocabulary, word for
//! word; what makes it different is that nothing above it proves anything
//! about those words first, and that the program runs here, in this process,
//! rather than being handed to a loader.
//!
//! The two places this machine is not the kernel's are exactly the two places
//! a placement decision has to read: [`Machine::capabilities`] and the
//! [`crate::options::UbpfMachineOptions`] its lowering follows.
//!
//! Nothing here allocates. The register file is a fixed array whose width is
//! the trait's own parameter, the return stack is a fixed array whose depth
//! is another, and linear memory is a slice the caller lends.

use ::core::num::NonZeroU32;

use ::polyasm_format::{
    executable::Opcode,
    ir::Program,
    operands::OpCode,
    register::Register,
    syscall::{self, Id},
};
use ::polytime_core::{
    Result,
    capability::{Arch, Capabilities, Ground, Instructions, Ordering, Windows},
    environment::{Calling, Environment},
    packet::{Context, ContextAddress, Identity, Lookup},
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Selecting,
        Trapped,
    },
};
use ::polytime_machine_ebpf::{
    BpfMachineOptions, Fixup, INSTRUCTION_BYTES, Insn, Opened, Relocation,
    Selected,
    consts::{
        ALU32, ALU64, ATOMIC_CMPXCHG, ATOMIC_FETCH, ATOMIC_XCHG, CALL_PSEUDO,
        CARRY, FRAME_POINTER, HALF_WORD_BITS, JMP, JMP32, LD, LDX,
        LOW_WORD_MASK, MODE_ATOMIC, MODE_IMM, MODE_MEM, NIBBLE, NO_FRAME_BYTES,
        OP_ADD, OP_AND, OP_ARSH, OP_CALL, OP_DIV, OP_END, OP_EXIT, OP_JA,
        OP_JEQ, OP_JGE, OP_JGT, OP_JLE, OP_JLT, OP_JNE, OP_JSGE, OP_JSGT,
        OP_JSLE, OP_JSLT, OP_LSH, OP_MOD, OP_MOV, OP_MUL, OP_NEG, OP_OR,
        OP_RSH, OP_SUB, OP_XOR, REFUSED_STATUS, SIGN_SHIFT, SIGNED, SIZE_B,
        SIZE_DW, SIZE_H, SIZE_W, SKIPS_ONE, SOURCE_IMMEDIATE, SOURCE_REGISTER,
        STX, UNRESOLVED_TRANSFER, WORD_BITS,
    },
    select::{self, Assembler, Bytes, Counted},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{
        BigPrimitive, Primitive, ShortPrimitive, SignedPrimitive,
        UnsignedPrimitive,
    },
};

use crate::{
    consts::{HOST_CALL_WIDTH, MACHINE_REGISTERS, PRESERVED_REGISTERS},
    options::UbpfMachineOptions,
    packet::{self, Packets, NATIVE_PACKET},
    run::{
        Atomic, HostCallSource, Shape, TransferDistance, atomic, extended,
        narrowed, operate, shape, swapped, taken, widened,
    },
};

/// One physical register named by an eBPF instruction word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
enum BpfRegister {
    R0 = 0,
    R1 = 1,
    R2 = 2,
    R3 = 3,
    R4 = 4,
    R5 = 5,
    R6 = 6,
    R7 = 7,
    R8 = 8,
    R9 = 9,
    FramePointer = 10,
}

/// The two physical registers packed into one eBPF instruction byte.
///
/// The field names make their order part of the value rather than part of a
/// caller's memory.  This is the last representation before the wire byte;
/// everywhere above it keeps a closed register name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct RegisterPair {
    destination: BpfRegister,
    source: BpfRegister,
}

/// The non-register source field carried by a local eBPF call.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
enum CallSource {
    LocalRecord = CALL_PSEUDO,
}

/// The destination register and typed source mode of a local eBPF call.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct CallRegisterPair {
    destination: BpfRegister,
    source: CallSource,
}

impl RegisterPair {
    /// Packs the two closed names into the byte eBPF specifies.
    #[inline]
    const fn byte(self) -> u8 {
        self.destination.number() | (self.source.number() << NIBBLE)
    }
}

impl CallRegisterPair {
    /// Packs a local-call source mode into the register byte eBPF specifies.
    #[inline]
    const fn byte(self) -> u8 {
        self.destination.number() | ((self.source as u8) << NIBBLE)
    }
}

/// Which target-owned register an encoding needs, counted from `r9` down.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ScratchRegister {
    First,
    Second,
    Third,
    Fourth,
}

/// The two words that carry one eBPF double-word immediate.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct ImmediateHalves {
    low: i32,
    high: i32,
}

/// A packet pointer stored in one aligned or unaligned eight-byte guest cell.
#[derive(Copy, Clone)]
struct StoredPointer {
    address: usize,
    identity: Identity,
}

/// A position in the selected instruction sequence.
struct SelectionPosition<'a> {
    emits: &'a [Selected],
    upto: usize,
}

/// One unresolved branch site and the typed step it targets.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct PendingTransfer {
    instruction: u32,
    target_step: u32,
}

/// One unresolved local-call site and the typed record it targets.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct PendingCall {
    instruction: u32,
    target_record: u32,
}

impl ImmediateHalves {
    /// Splits one register value at the wire's fixed word boundary.
    #[inline]
    fn from_value(value: u64) -> Self {
        // SAFETY: masking to the low word and shifting one word each leave a
        // value exactly representable by `u32`.
        let (low, high) = unsafe {
            (
                u32::from_usize_unchecked((value & LOW_WORD_MASK).to_usize())
                    .to_signed(),
                u32::from_usize_unchecked((value >> u32::BITS).to_usize())
                    .to_signed(),
            )
        };
        Self { low, high }
    }
}

impl BpfRegister {
    /// Decodes the physical register nibble carried by one eBPF word.
    #[inline]
    fn decode(number: u8) -> Result<Self> {
        let register = match number {
            0 => Self::R0,
            1 => Self::R1,
            2 => Self::R2,
            3 => Self::R3,
            4 => Self::R4,
            5 => Self::R5,
            6 => Self::R6,
            7 => Self::R7,
            8 => Self::R8,
            9 => Self::R9,
            10 => Self::FramePointer,
            _ => bail!(InvalidData, "no eBPF register is encoded as {number}"),
        };
        Ok(register)
    }

    /// Answers this physical register's instruction-set number.
    #[inline]
    const fn number(self) -> u8 {
        self as u8
    }

    /// Answers this physical register's host-array index.
    #[inline]
    const fn index(self) -> usize {
        self.number() as usize
    }
}

/// Registers a host operation reads its arguments from, in signature order.
const HOST_ARGUMENT_REGISTERS: [BpfRegister; 5] = [
    BpfRegister::R1,
    BpfRegister::R2,
    BpfRegister::R3,
    BpfRegister::R4,
    BpfRegister::R5,
];

/// Registers a host operation writes its answers to, in signature order.
const HOST_ANSWER_REGISTERS: [BpfRegister; 6] = [
    BpfRegister::R0,
    BpfRegister::R1,
    BpfRegister::R2,
    BpfRegister::R3,
    BpfRegister::R4,
    BpfRegister::R5,
];

/// Registers an eBPF callee must preserve for its caller.
const PRESERVED_REGISTER_NAMES: [BpfRegister; PRESERVED_REGISTERS] = [
    BpfRegister::R6,
    BpfRegister::R7,
    BpfRegister::R8,
    BpfRegister::R9,
];

/// One call into an eBPF helper namespace supplied by the machine's host.
///
/// This is deliberately not [`Calling`]. A PolyASM host call names a typed
/// descriptor in the closed syscall table, while an adopted eBPF program
/// names a helper in the namespace of the runtime that supplied that program.
/// The two namespaces can contain the same number and mean different things,
/// so a caller opts into this boundary explicitly with
/// [`UbpfMachine::serve_helpers`].
pub struct HelperCalling<'a> {
    /// The helper number carried by the eBPF call instruction.
    pub ordinal: u32,

    /// The five argument registers, `r1` through `r5`, in wire order.
    pub arguments: [u64; 5],

    /// The guest address space the helper may read or write.
    pub memory: &'a mut [u8],
}

/// A host-supplied eBPF helper dispatcher.
///
/// One function pointer keeps the machine allocation-free. Its answer is
/// written to `r0`, which is the single result register the eBPF calling
/// convention defines.
pub type Helper = for<'a> fn(HelperCalling<'a>) -> Result<u64>;

/// One suspended caller.
///
/// The slot to come back to, the frame pointer to come back with, and what
/// the registers a call preserves held while the caller was running.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Return {
    /// The frame pointer the caller is running with.
    pub pointer: u64,

    /// The slot the caller resumes at.
    pub slot: u32,

    /// What the caller's preserved registers held when it called.
    ///
    /// eBPF's calling convention divides the file: `r0` answers, `r1` through
    /// `r5` are the arguments a callee may spend, and
    /// [`::polytime_machine_ebpf::consts::FIRST_PRESERVED`] up to the frame
    /// pointer are the caller's to get back. The kernel's own interpreter
    /// gives a called body a register file of its own and its compilers spill
    /// these four into the callee's frame; either way the caller reads them
    /// back unchanged, and this machine gave the callee the caller's file and
    /// kept nothing.
    ///
    /// Upstream's `call_local` is the case that says so: its callee clears
    /// these four before answering and its caller reads one of them back
    /// afterwards. This runtime answered `-1` where the kernel answers `1`.
    pub preserved: [u64; PRESERVED_REGISTERS],

    /// Packet allocation identities retained with the preserved values.
    pub provenance: [Option<Identity>; PRESERVED_REGISTERS],
}

/// The machine userspace BPF is.
///
/// `REGISTERS` is the guest file, `STEPS` the arena this machine writes into,
/// and `DEPTH` how many suspended callers the return stack holds. All
/// three are const generics because a machine can be hardware and hardware
/// has no heap; this one is not hardware, and is written under the same
/// constraint anyway so that the two machines sharing this instruction set
/// are written the same way.
pub struct UbpfMachine<
    'a,
    const REGISTERS: usize,
    const STEPS: usize,
    const DEPTH: usize,
> {
    emission: BpfMachineOptions,
    code: [Insn; STEPS],
    labels: [Option<u32>; STEPS],
    fixups: [Fixup; STEPS],
    relocations: [Relocation; STEPS],
    opened: [Opened; STEPS],
    helper: Option<Helper>,
    unwind_helper: Option<u32>,
    linear: &'a mut [u8],
    packets: &'a [Context<'a>],
    provenance: [Option<Identity>; MACHINE_REGISTERS],
    stored_pointers: [Option<StoredPointer>; STEPS],
    options: UbpfMachineOptions,
    pointer: u64,
    registers: [u64; MACHINE_REGISTERS],
    retired: u64,
    returns: [Return; DEPTH],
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

impl<'a, const REGISTERS: usize, const STEPS: usize, const DEPTH: usize>
    UbpfMachine<'a, REGISTERS, STEPS, DEPTH>
{
    /// Reads a machine that runs in `linear` and spells what `options` asks.
    pub fn new(linear: &'a mut [u8], options: UbpfMachineOptions) -> Self {
        let pointer = u64::from_usize(linear.len());
        let emission = options.emission();
        Self {
            emission,
            code: [Insn::EMPTY; STEPS],
            labels: [None; STEPS],
            fixups: [Fixup::EMPTY; STEPS],
            relocations: [Relocation::EMPTY; STEPS],
            opened: [Opened::EMPTY; STEPS],
            helper: None,
            unwind_helper: None,
            linear,
            packets: &[],
            provenance: [None; MACHINE_REGISTERS],
            stored_pointers: [None; STEPS],
            options,
            pointer,
            registers: [0; MACHINE_REGISTERS],
            retired: 0,
            returns: [Return {
                pointer: 0,
                slot: 0,
                preserved: [0; PRESERVED_REGISTERS],
                provenance: [None; PRESERVED_REGISTERS],
            }; DEPTH],
            written: 0,
            fixup_count: 0,
            relocation_count: 0,
            opened_count: 0,
            steps: 0,
            open: None,
            record_slot: 0,
            frame_bytes: NO_FRAME_BYTES,
            frame_peak: NO_FRAME_BYTES,
        }
    }

    /// Lends packet contexts independently of the mutable guest address space.
    #[inline]
    pub fn bind_packets(&mut self, binding: Packets<'a>) -> Result<()> {
        for (index, context) in binding.contexts.iter().copied().enumerate() {
            packet::validate(context)?;
            if binding.contexts[..index].iter().any(|previous| {
                previous.address == context.address || previous.identity == context.identity
            }) {
                bail!(InvalidInput, "packet contexts repeat an address or identity")
            }
        }
        self.packets = binding.contexts;
        self.provenance = [None; MACHINE_REGISTERS];
        self.stored_pointers = [None; STEPS];
        Ok(())
    }

    /// Answers every instruction written, in the order it is written.
    #[inline]
    pub fn instructions(&self) -> &[Insn] {
        self.code.get(..self.written).unwrap_or_default()
    }

    /// Answers every record that is opened, in the order it is opened.
    #[inline]
    pub fn opened(&self) -> &[Opened] {
        self.opened.get(..self.opened_count).unwrap_or_default()
    }

    /// Answers every local call whose target record a linker still owes.
    #[inline]
    pub fn relocations(&self) -> &[Relocation] {
        self.relocations
            .get(..self.relocation_count)
            .unwrap_or_default()
    }

    /// Takes instruction words this machine did not write, as one record.
    ///
    /// It stands here because this is the machine that *runs* an arena: an
    /// outside program reaches a run through this door and through no other.
    ///
    /// A record taken in this way is entered exactly as an emitted one is.
    /// [`Machine::enter`] finds it the same way, because it reads
    /// [`Self::opened`] and not how a record came to be there.
    ///
    /// [`Machine::enter`]: ::polytime_core::machine::Machine::enter
    #[inline]
    pub fn adopt(&mut self, record: u32, words: &[Insn]) -> Result<()> {
        if !self.options.frame_bytes.is_multiple_of(16) {
            bail!(
                InvalidInput,
                "local function stack use ({}) is not aligned to sixteen bytes",
                self.options.frame_bytes
            )
        }
        if self.open.is_some() {
            bail!(InvalidInput, "words arrived while a record stands open")
        }
        if self.opened().iter().any(|opened| opened.record == record) {
            bail!(InvalidInput, "record {record} has already been adopted")
        }
        let first = self.written;
        if words.len() > STEPS.saturating_sub(first) {
            bail!(
                OutOfMemory,
                "the adopted program exceeds the instruction arena"
            )
        }
        Self::validate(words)?;
        let Some(slots) = self
            .code
            .get_mut(first..)
            .and_then(|rest| rest.get_mut(..words.len()))
        else {
            bail!(
                OutOfMemory,
                "this machine holds {} further slots and is given {}",
                STEPS.saturating_sub(first),
                words.len()
            )
        };
        slots.copy_from_slice(words);
        let (Some(count), Some(at)) =
            (u32::try_from_usize(words.len()), u32::try_from_usize(first))
        else {
            bail!(OutOfMemory, "this machine holds more slots than one counts")
        };
        let Some(slot) = self.opened.get_mut(self.opened_count) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        *slot = Opened {
            record,
            first: at,
            count,
            frame_bytes: NO_FRAME_BYTES,
        };
        self.opened_count += 1;
        self.written = first.saturating_add(words.len());
        Ok(())
    }

    /// Answers the policy this machine spells and runs by.
    #[inline]
    pub const fn options(&self) -> &UbpfMachineOptions {
        &self.options
    }

    /// Selects the eBPF helper namespace used by adopted programs.
    ///
    /// Once selected, every eBPF helper call reaches this dispatcher instead
    /// of the closed PolyASM syscall table. That explicit choice prevents an
    /// upstream helper numbered zero from being mistaken for PolyASM's eDMA
    /// operation numbered zero.
    #[inline]
    pub fn serve_helpers(&mut self, helper: Helper) {
        self.helper = Some(helper);
    }

    /// Selects the eBPF helper whose zero answer unwinds the whole program.
    ///
    /// This is uBPF's optional helper extension. It applies only to an
    /// explicitly installed eBPF dispatcher and never to PolyASM syscalls.
    #[inline]
    pub fn unwind_on_zero(&mut self, ordinal: u32) -> Result<()> {
        if self.unwind_helper.is_some() {
            bail!(InvalidInput, "an unwind helper has already been selected")
        }
        self.unwind_helper = Some(ordinal);
        Ok(())
    }

    /// Checks outside instruction boundaries before publishing an adoption.
    ///
    /// These checks describe the bytecode format and local-call boundaries;
    /// plugin proofs and execution budgets remain owned by their callers.
    fn validate(words: &[Insn]) -> Result<()> {
        if words.is_empty() {
            bail!(InvalidData, "an adopted program contains no instructions")
        }
        let mut continuations = [false; STEPS];
        let mut entries = [false; STEPS];
        entries[0] = true;
        let mut slot = 0;
        while let Some(insn) = words.get(slot).copied() {
            let destination = BpfRegister::decode(insn.destination())?;
            BpfRegister::decode(insn.source())?;
            let instruction = shape(insn)?;
            if destination == BpfRegister::FramePointer
                && matches!(
                    instruction,
                    Shape::Extend { .. }
                        | Shape::Load { .. }
                        | Shape::Operate { .. }
                        | Shape::Swap { .. }
                        | Shape::Wide
                )
            {
                bail!(
                    InvalidData,
                    "an adopted instruction writes the frame pointer"
                )
            }
            match instruction {
                Shape::Atomic { .. } => {
                    atomic(insn.immediate)?;
                }
                Shape::Continuation => {
                    bail!(
                        InvalidData,
                        "a wide continuation has no first instruction"
                    )
                }
                Shape::Operate {
                    operation,
                    wide,
                    signed,
                    ..
                } => {
                    operate(operation, wide, signed, 0, 0)?;
                }
                Shape::Swap { bits, order } => {
                    swapped(0, bits, order)?;
                }
                Shape::Wide => {
                    let upper =
                        words.get(slot + 1).copied().ok_or_else(|| {
                            error!(
                                InvalidData,
                                "a wide constant lost its upper half"
                            )
                        })?;
                    if shape(upper)? != Shape::Continuation {
                        bail!(
                            InvalidData,
                            "a wide constant has an invalid upper half"
                        )
                    }
                    continuations[slot + 1] = true;
                    slot += 1;
                }
                Shape::Call => {
                    let target = i64::try_from_usize(slot)
                        .and_then(|at| {
                            at.checked_add(i64::from(insn.immediate))
                        })
                        .and_then(|at| at.checked_add(1))
                        .and_then(|at| usize::try_from(at).ok())
                        .filter(|at| *at < words.len())
                        .ok_or_else(|| {
                            error!(
                                InvalidData,
                                "a local call leaves the adopted program"
                            )
                        })?;
                    entries[target] = true;
                }
                _ => {}
            }
            slot += 1;
        }
        let mut entry = 0;
        for (slot, insn) in words.iter().copied().enumerate() {
            if entries[slot] {
                if continuations[slot] {
                    bail!(
                        InvalidData,
                        "a local call targets a wide continuation"
                    )
                }
                if slot > 0 {
                    let terminal = shape(words[slot - 1])?;
                    if !matches!(
                        terminal,
                        Shape::Leave
                            | Shape::Transfer {
                                operation: OP_JA,
                                ..
                            }
                    ) {
                        bail!(
                            InvalidData,
                            "a subprogram falls through into another subprogram"
                        )
                    }
                }
                entry = slot;
            }
            if continuations[slot] {
                continue;
            }
            if let Shape::Transfer {
                distance,
                operation,
                ..
            } = shape(insn)?
            {
                let displacement = match distance {
                    TransferDistance::Offset => i64::from(insn.offset),
                    TransferDistance::Immediate => i64::from(insn.immediate),
                };
                let target = i64::try_from_usize(slot)
                    .and_then(|at| at.checked_add(displacement))
                    .and_then(|at| at.checked_add(1))
                    .and_then(|at| usize::try_from(at).ok())
                    .filter(|at| *at < words.len())
                    .ok_or_else(|| {
                        error!(InvalidData, "a jump leaves the adopted program")
                    })?;
                if continuations[target] {
                    bail!(InvalidData, "a jump targets a wide continuation")
                }
                if operation == OP_JA && target == slot {
                    bail!(InvalidData, "an unconditional jump targets itself")
                }
                if target < entry
                    || (target > slot
                        && entries[slot + 1..=target].contains(&true))
                {
                    bail!(InvalidData, "a jump leaves its local subprogram")
                }
            }
        }
        let terminal = shape(*words.last().ok_or_else(|| {
            error!(InvalidData, "an adopted program is empty")
        })?)?;
        if !matches!(
            terminal,
            Shape::Leave
                | Shape::Transfer {
                    operation: OP_JA,
                    ..
                }
        ) {
            bail!(
                InvalidData,
                "the last subprogram has no exit or unconditional jump"
            )
        }
        Ok(())
    }

    /// Answers how many instructions the last run retired.
    #[inline]
    pub const fn retired(&self) -> u64 {
        self.retired
    }

    /// Forgets everything written, keeping the policy it is built with.
    #[inline]
    pub fn forget(&mut self) {
        self.written = 0;
        self.fixup_count = 0;
        self.relocation_count = 0;
        self.opened_count = 0;
        self.steps = 0;
        self.open = None;
        self.record_slot = 0;
        self.frame_bytes = NO_FRAME_BYTES;
        self.frame_peak = NO_FRAME_BYTES;
        self.pointer = u64::from_usize(self.linear.len());
        self.registers = [0; MACHINE_REGISTERS];
        self.provenance = [None; MACHINE_REGISTERS];
        self.stored_pointers = [None; STEPS];
        self.retired = 0;
    }

    /// Counts physical words without assuming the kernel packet lowering size.
    fn selected_slot(&self, position: SelectionPosition<'_>) -> Result<u32> {
        let before = position.emits.get(..position.upto)
            .ok_or_else(|| error!(InvalidData, "a selected branch leaves its record"))?;
        let mut counting = Assembler::new(&self.emission, REGISTERS, Counted, 0);
        for selected in before {
            match selected.opcode()?.operand_layout() {
                ::polyasm_format::executable::OperandLayout::PacketAbsolute
                | ::polyasm_format::executable::OperandLayout::PacketIndirect
                | ::polyasm_format::executable::OperandLayout::PacketBoundary => {
                    counting.put(Insn::EMPTY)?;
                }
                _ => counting.lower(selected, Some(0))?,
            }
        }
        Ok(counting.written())
    }

    /// Writes one already-decided eBPF word into this machine's arena.
    ///
    /// This primitive knows no PolyASM opcode and makes no semantic choice;
    /// the typed `emit_*` body above it has already chosen every field.
    #[inline]
    fn encode(&mut self, instruction: Insn) -> Result<u32> {
        if self.open.is_none() {
            bail!(InvalidInput, "a directive arrived with no record open")
        }
        let Some(at) = u32::try_from_usize(self.written) else {
            bail!(OutOfMemory, "this machine wrote past what a step can count")
        };
        let Some(slot) = self.code.get_mut(self.written) else {
            bail!(OutOfMemory, "this machine holds no further instruction")
        };
        *slot = instruction;
        let Some(next) = self.written.checked_add(1) else {
            bail!(OutOfMemory, "this machine wrote past what a slot can count")
        };
        self.written = next;
        Ok(at)
    }

    /// Maps one typed guest-register name onto the physical eBPF file.
    #[inline]
    fn guest(&self, register: Register) -> Result<BpfRegister> {
        let physical = match register {
            Register::R0 => BpfRegister::R0,
            Register::R1 => BpfRegister::R1,
            Register::R2 => BpfRegister::R2,
            Register::R3 => BpfRegister::R3,
            Register::R4 => BpfRegister::R4,
            Register::R5 => BpfRegister::R5,
            Register::R6 => BpfRegister::R6,
            Register::R7 => BpfRegister::R7,
            Register::R8 => BpfRegister::R8,
            Register::R9 => BpfRegister::R9,
            _ => bail!(
                InvalidInput,
                "{register:?} names no writable physical eBPF register"
            ),
        };
        if physical.index() >= REGISTERS {
            bail!(
                InvalidInput,
                "{register:?} lies past this guest file of {REGISTERS} registers"
            )
        }
        Ok(physical)
    }

    /// Answers one target-owned physical register, if the guest left it free.
    #[inline]
    fn scratch(&self, register: ScratchRegister) -> Result<BpfRegister> {
        let physical = match register {
            ScratchRegister::First => BpfRegister::R9,
            ScratchRegister::Second => BpfRegister::R8,
            ScratchRegister::Third => BpfRegister::R7,
            ScratchRegister::Fourth => BpfRegister::R6,
        };
        if REGISTERS > physical.index() {
            bail!(
                Unsupported,
                "the guest file leaves no requested target-owned eBPF register"
            )
        }
        Ok(physical)
    }

    /// Narrows one memory displacement to the field eBPF carries.
    #[inline]
    fn displacement(offset: i64) -> Result<i16> {
        i16::try_from(offset).map_err(|_| {
            error!(
                InvalidInput,
                "eBPF's displacement halfword cannot hold {offset}"
            )
        })
    }

    /// Records one typed transfer's unresolved landing.
    fn note(&mut self, pending: PendingTransfer) -> Result<()> {
        let PendingTransfer {
            instruction,
            target_step,
        } = pending;
        let Some(slot) = self.fixups.get_mut(self.fixup_count) else {
            bail!(OutOfMemory, "this machine holds no further transfer")
        };
        *slot = Fixup {
            at: instruction,
            step: target_step,
        };
        self.fixup_count += 1;
        Ok(())
    }

    /// Records one typed direct call's unresolved target record.
    fn relocate(&mut self, pending: PendingCall) -> Result<()> {
        let PendingCall {
            instruction,
            target_record,
        } = pending;
        let Some(within) = self.open else {
            bail!(InvalidInput, "a call arrived with no record open")
        };
        let Some(slot) = self.relocations.get_mut(self.relocation_count) else {
            bail!(OutOfMemory, "this machine holds no further call")
        };
        *slot = Relocation {
            at: instruction,
            record: target_record,
            within,
        };
        self.relocation_count += 1;
        Ok(())
    }

    /// Answers one register, the frame pointer included.
    fn read(&self, register: BpfRegister) -> Result<u64> {
        if register == BpfRegister::FramePointer {
            return Ok(self.pointer);
        }
        self.registers
            .get(register.index())
            .copied()
            .ok_or_else(|| {
                error!(InvalidInput, "no register r{}", register.number())
            })
    }

    /// Writes one register, refusing the frame pointer as the kernel does.
    fn write(&mut self, register: BpfRegister, value: u64) -> Result<()> {
        if register == BpfRegister::FramePointer {
            bail!(InvalidInput, "the frame pointer is not writable")
        }
        self.provenance[register.index()] = None;
        *self.registers.get_mut(register.index()).ok_or_else(|| {
            error!(InvalidInput, "no register r{}", register.number())
        })? = value;
        Ok(())
    }

    /// Answers the byte range one access names, or refuses it.
    fn cell(
        &self,
        base: BpfRegister,
        offset: i16,
        bytes: u32,
    ) -> Result<usize> {
        let address = i64::try_from(self.read(base)?)
            .ok()
            .and_then(|base| base.checked_add(i64::from(offset)))
            .and_then(|address| usize::try_from(address).ok())
            .ok_or_else(|| {
                error!(InvalidInput, "the guest named an address it has not")
            })?;
        if address.saturating_add(bytes.to_usize()) > self.linear.len() {
            bail!(InvalidInput, "the guest addressed past its memory")
        }
        Ok(address)
    }

    /// Reads one little-endian cell of `bytes` bytes.
    fn peek(&self, base: BpfRegister, offset: i16, bytes: u32) -> Result<u64> {
        if let Some(identity) = self.provenance[base.index()] {
            let context = self.packets.iter().find(|context| context.identity == identity)
                .ok_or_else(|| error!(InvalidInput, "packet pointer lost its context"))?;
            let address = self.read(base)?.checked_add_signed(i64::from(offset))
                .ok_or_else(|| error!(InvalidInput, "packet pointer arithmetic overflows"))?;
            let position = address.checked_sub(context.storage.address.value)
                .and_then(|position| usize::try_from(position).ok())
                .ok_or_else(|| error!(InvalidInput, "packet pointer precedes its allocation"))?;
            let end = position.checked_add(bytes.to_usize())
                .ok_or_else(|| error!(InvalidInput, "packet pointer access overflows"))?;
            let source = context.storage.bytes.get(position..end)
                .ok_or_else(|| error!(InvalidInput, "packet pointer leaves its contiguous allocation"))?;
            let mut value = [0; 8];
            value[..source.len()].copy_from_slice(source);
            return Ok(u64::from_le_bytes(value));
        }
        let address = self.cell(base, offset, bytes)?;
        let mut cells = [u8::ZERO; size_of::<u64>()];
        for (index, slot) in cells.iter_mut().take(bytes.to_usize()).enumerate()
        {
            *slot = address
                .checked_add(index)
                .and_then(|at| self.linear.get(at))
                .copied()
                .ok_or_else(|| {
                    error!(InvalidData, "a load reached past the window")
                })?;
        }
        Ok(u64::from_le_bytes(cells))
    }

    /// Writes one little-endian cell of `bytes` bytes.
    #[inline]
    fn poke(
        &mut self,
        base: BpfRegister,
        offset: i16,
        bytes: u32,
        value: u64,
    ) -> Result<()> {
        if self.provenance[base.index()].is_some() {
            bail!(InvalidInput, "borrowed packet storage is not writable")
        }
        let address = self.cell(base, offset, bytes)?;
        for stored in &mut self.stored_pointers {
            if stored.is_some_and(|pointer| {
                pointer.address < address + bytes.to_usize()
                    && address < pointer.address + size_of::<u64>()
            }) {
                *stored = None;
            }
        }
        let cells = value.to_le_bytes();
        for (index, byte) in cells.iter().take(bytes.to_usize()).enumerate() {
            let slot = address
                .checked_add(index)
                .and_then(|at| self.linear.get_mut(at))
                .ok_or_else(|| {
                    error!(InvalidData, "a store reached past the window")
                })?;
            *slot = *byte;
        }
        Ok(())
    }

    /// Performs one read-modify-write of memory.
    ///
    /// # One thread is a reason to run it, not a reason to refuse it
    ///
    /// This refused every atomic, saying the runtime is one thread and serves
    /// no atomic step. That is backwards. Indivisibility is a claim about what
    /// another thread can observe in the middle, and a run with no other
    /// thread has no middle anything can observe: the read, the step and the
    /// write back *are* the atomic here, and performing them is exactly
    /// right. Refusing them makes the two machines two machines, because the
    /// kernel runs a program holding an atomic and a refusing runtime stops
    /// on one.
    ///
    /// It also leaves every atomic this machine writes unrun, which is
    /// what lets an emitter put `BPF_DW` in the size field of a four-byte
    /// atomic and stay green: the disassembler names the word, the verifier
    /// admits it, and nothing reads the cell afterwards to find eight bytes
    /// changed where four are asked for.
    ///
    /// # Which register the value the cell held lands in
    ///
    /// The source register, for a fetching operation and for an exchange,
    /// which is the eBPF rule and why the emitter refuses a fetching atomic
    /// whose destination is not its operand. A compare-and-swap answers into
    /// `r0` instead, because `r0` is where it read the expected value from.
    fn atomically(
        &mut self,
        atomic: Atomic,
        base: BpfRegister,
        source: BpfRegister,
        offset: i16,
        width: u32,
    ) -> Result<()> {
        let wide = width == u64::BITS / u8::BITS;
        let held = self.peek(base, offset, width)?;
        let operand = self.read(source)?;
        match atomic {
            Atomic::CompareAndSwap => {
                let expected = self.read(BpfRegister::R0)?;
                if narrowed(held, wide) == narrowed(expected, wide) {
                    self.poke(base, offset, width, operand)?;
                }
                self.write(BpfRegister::R0, held)?;
            }
            Atomic::Exchange => {
                self.poke(base, offset, width, operand)?;
                self.write(source, held)?;
            }
            Atomic::Operate { fetch, operation } => {
                let answer = operate(operation, wide, false, held, operand)?;
                self.poke(base, offset, width, answer)?;
                if fetch {
                    self.write(source, held)?;
                }
            }
        }
        Ok(())
    }

    /// Answers the slot one record's first instruction occupies.
    fn entry(&self, record: u32) -> Result<u32> {
        self.opened()
            .iter()
            .find(|opened| opened.record == record)
            .map(|opened| opened.first)
            .ok_or_else(|| error!(NotFound, "no record {record} is emitted"))
    }

    /// Answers the slot one local call at `slot` enters.
    ///
    /// Two channels name it and the relocation table is read first, because
    /// that is the one the emitter beside this runtime fills: it writes a call
    /// with an empty immediate and a relocation naming the record, since the
    /// displacement between the two records is not known when the word is
    /// written. A word carrying both would otherwise be read the other way,
    /// and an empty immediate is a legal displacement — it names the very next
    /// instruction — so the two readings collide at exactly the word this
    /// emitter writes.
    ///
    /// The word's own immediate is the second answer and it is the whole of
    /// what a program from anywhere else carries: eBPF names a local call's
    /// target as a count of instruction slots from the word after the call.
    /// This machine read the relocation table alone and answered "names no
    /// record" for every call in a program it did not write, which is what
    /// upstream's corpus said on the first run it ever had. A `call` is not a
    /// word this runtime lacks — it is a word it ran only for itself.
    fn landing(&self, slot: u32, immediate: i32) -> Result<u32> {
        if let Some(relocation) = self
            .relocations()
            .iter()
            .find(|relocation| relocation.at == slot)
        {
            return self.entry(relocation.record);
        }
        let landed = i64::from(slot)
            .checked_add(i64::from(immediate))
            .and_then(|landed| landed.checked_add(i64::ONE))
            .and_then(|landed| u32::try_from(landed).ok());
        landed.ok_or_else(|| {
            error!(
                InvalidData,
                "a call at slot {slot} names {immediate} slots away, which is \
                 no slot a program holds"
            )
        })
    }

    /// Executes the typed host-operation boundary carried by one eBPF call.
    fn handshake(&mut self, ordinal: u32) -> Result<()> {
        if let Some(helper) = self.helper {
            let mut arguments = [0_u64; HOST_ARGUMENT_REGISTERS.len()];
            for (argument, register) in
                arguments.iter_mut().zip(HOST_ARGUMENT_REGISTERS)
            {
                *argument = self.read(register)?;
            }
            self.stored_pointers = [None; STEPS];
            let answer = helper(HelperCalling {
                ordinal,
                arguments,
                memory: &mut *self.linear,
            })?;
            self.write(BpfRegister::R0, answer)?;
            return Ok(());
        }
        let id = u8::try_from(ordinal)
            .map_err(|_| error!(Unsupported, "no host call {ordinal}"))?;
        let descriptor = syscall::by_id(id)
            .ok_or_else(|| error!(Unsupported, "no host call {ordinal}"))?;
        let argument_count = descriptor.params().len();
        let result_count = descriptor.returns().len();
        if argument_count > HOST_ARGUMENT_REGISTERS.len() {
            bail!(
                Unsupported,
                "{} takes more arguments than the eBPF call bank holds",
                descriptor.name()
            )
        }
        if result_count > HOST_ANSWER_REGISTERS.len() {
            bail!(
                Unsupported,
                "{} returns more answers than the eBPF call bank holds",
                descriptor.name()
            )
        }
        let mut arguments = [0; HOST_CALL_WIDTH];
        for (argument, register) in arguments
            .iter_mut()
            .zip(HOST_ARGUMENT_REGISTERS)
            .take(argument_count)
        {
            *argument = self.read(register)?;
        }
        let mut answers = [0; HOST_CALL_WIDTH];
        let answered = Environment::call(
            self,
            Calling {
                ordinal,
                arguments: &arguments[..argument_count],
                answers: &mut answers[..result_count],
            },
        )?;
        if answered > result_count {
            bail!(
                InvalidData,
                "{} returned more answers than its signature declares",
                descriptor.name()
            )
        }
        for (answer, register) in
            answers.iter().zip(HOST_ANSWER_REGISTERS).take(answered)
        {
            self.write(register, *answer)?;
        }
        Ok(())
    }
}

impl<const REGISTERS: usize, const STEPS: usize, const DEPTH: usize> Environment
    for UbpfMachine<'_, REGISTERS, STEPS, DEPTH>
{
    /// Answers what userspace BPF can do, which is the same instruction set
    /// under none of the verifier's restrictions.
    ///
    /// Five fields differ from the kernel machine's and nothing else does.
    /// `ground` is hosted rather than virtual, because this runs in a process
    /// and can be handed a pointer to that process's memory. `heap` is true
    /// for the same reason. `linear_bytes` is the window the caller lent
    /// rather than zero, because there is no verifier to demand a proof
    /// before it is addressed. `stack_bytes` is what a caller asked for
    /// rather than five hundred and twelve. And
    /// `integer_divide` is true by default, because whether a signed divide
    /// exists is a question about which revision of the instruction set the
    /// runtime implements, and the runtime is the one in this crate.
    ///
    /// [`Capabilities::requires`] is the last difference and the one this
    /// pair is built to produce. It is empty here and it is
    /// [`::polytime_machine_ebpf::consts::REQUIRES`] on the kernel machine,
    /// and that one field is the whole of what a verifier is to a placement:
    /// the kernel machine names `Role::Loops`, `Demands::met_by` reads the
    /// chain's verdict for that role, and a record whose loops nothing proved
    /// to end is declined before it is walked. A userspace run has no loader
    /// above it, names nobody, and takes the body.
    ///
    /// Naming the role *is* the demand, and no field of this machine's says
    /// it a second time. Whether a body's loops are bounded is a question
    /// answered over the body's own steps, which is a plugin's subject and
    /// never a machine's; a `bounded_loops` beside the name is a second
    /// answer to one question and is gone. So is every ceiling: how many
    /// instructions a body may hold and how deep it may call are numbers a
    /// check enforces, so they are a plugin's too.
    ///
    /// This is therefore the one answer
    /// [`crate::UbpfMachineOptions::as_the_kernel_would`] does not reach.
    /// That policy changes numbers, and the plugin chain is not a number this
    /// machine holds.
    ///
    /// # What may take a body away
    ///
    /// [`::polytime_core::capability::Context::None`], inherited from
    /// [`Capabilities::BPF`], and the same answer the kernel machine gives.
    /// [`Self::enter`] runs a record to its `exit` in this process and there
    /// is no point at which it hands the target over: the register file, the
    /// frame pointer and the return stack are this machine's own fields and
    /// could be described to a scheduler, but nothing here suspends and
    /// nothing above it resumes. Answering [`Context::Cooperative`] would name
    /// a yield this runtime does not have.
    fn capabilities(&self) -> Capabilities {
        let mut instructions =
            Instructions::FUSED_BRANCH.union(Instructions::FOLD_IMMEDIATE);
        instructions
            .set(Instructions::INTEGER_DIVIDE, self.options.signed_division);
        Capabilities {
            arch: Arch::Bpf,
            ground: Ground::Hosted,
            heap: true,
            held_registers: NonZeroU32::new(u32::from(FRAME_POINTER)),
            instructions,
            requires: &[],
            ordering: Ordering::Sequential,
            windows: Windows {
                linear_bytes: u64::from_usize(self.linear.len()),
                stack_base: 0,
                stack_bytes: u64::from(self.options.frame_bytes),
                read_only_bytes: 0,
                max_access_bytes: u64::BITS / u8::BITS,
            },
            ..Capabilities::BPF
        }
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    #[inline]
    fn packet(&mut self, lookup: Lookup) -> Option<Context<'_>> {
        self.packets.iter().copied().find(|context| context.address == lookup.address)
    }

    /// Answers the guest file, which is the front of the eBPF file.
    ///
    /// Not the whole array. This runtime holds all eleven eBPF registers
    /// because the words it runs name them: a conditional move, a
    /// doubled-width sum and a widening multiply are all written with
    /// registers between the guest file and the frame pointer. Those are the
    /// emitter's and not the guest's, so what is answered here stops where
    /// the guest file does, and a caller reading a register back reads one
    /// the guest can name.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        let guest = if REGISTERS < MACHINE_REGISTERS {
            REGISTERS
        } else {
            MACHINE_REGISTERS
        };
        self.registers.get_mut(..guest).unwrap_or_default()
    }

    /// Runs one emitted record in this process and answers its status.
    ///
    /// This is the whole of what the kernel machine refuses. There is no
    /// loader and no attachment: the words this machine wrote are fetched
    /// out of its own arena and executed here, which is what "userspace BPF"
    /// means and why no external runtime is reached for.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "ubpf_enter",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn enter(&mut self, record: u32) -> Result<u32> {
        let mut slot = self.entry(record)?.to_usize();
        let mut depth = 0_usize;
        self.pointer = u64::from_usize(self.linear.len());
        self.retired = 0;
        loop {
            self.retired += 1;
            let insn = *self.instructions().get(slot).ok_or_else(|| {
                error!(InvalidData, "a run left the program at slot {slot}")
            })?;
            let destination = BpfRegister::decode(insn.destination())?;
            let source = BpfRegister::decode(insn.source())?;
            let immediate = i64::from(insn.immediate).to_unsigned();
            match shape(insn)? {
                Shape::PacketDataLoad8Abs => {
                    let offset = i64::from(insn.immediate);
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.data_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..1_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketDataLoad16BeAbs => {
                    let offset = i64::from(insn.immediate);
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.data_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..2_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketDataLoad32BeAbs => {
                    let offset = i64::from(insn.immediate);
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.data_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..4_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketDataLoad8Ind => {
                    let offset = self.read(BpfRegister::decode(u8::try_from(insn.immediate).map_err(|_| error!(InvalidData, "packet offset names no register"))?)?)?.to_signed();
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.data_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..1_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketDataLoad16BeInd => {
                    let offset = self.read(BpfRegister::decode(u8::try_from(insn.immediate).map_err(|_| error!(InvalidData, "packet offset names no register"))?)?)?.to_signed();
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.data_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..2_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketDataLoad32BeInd => {
                    let offset = self.read(BpfRegister::decode(u8::try_from(insn.immediate).map_err(|_| error!(InvalidData, "packet offset names no register"))?)?)?.to_signed();
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.data_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..4_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketMacLoad8Abs => {
                    let offset = i64::from(insn.immediate);
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = context.mac_start.and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..1_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketMacLoad16BeAbs => {
                    let offset = i64::from(insn.immediate);
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = context.mac_start.and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..2_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketMacLoad32BeAbs => {
                    let offset = i64::from(insn.immediate);
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = context.mac_start.and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..4_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketMacLoad8Ind => {
                    let offset = self.read(BpfRegister::decode(u8::try_from(insn.immediate).map_err(|_| error!(InvalidData, "packet offset names no register"))?)?)?.to_signed();
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = context.mac_start.and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..1_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketMacLoad16BeInd => {
                    let offset = self.read(BpfRegister::decode(u8::try_from(insn.immediate).map_err(|_| error!(InvalidData, "packet offset names no register"))?)?)?.to_signed();
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = context.mac_start.and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..2_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketMacLoad32BeInd => {
                    let offset = self.read(BpfRegister::decode(u8::try_from(insn.immediate).map_err(|_| error!(InvalidData, "packet offset names no register"))?)?)?.to_signed();
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = context.mac_start.and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..4_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketNetworkLoad8Abs => {
                    let offset = i64::from(insn.immediate);
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.network_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..1_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketNetworkLoad16BeAbs => {
                    let offset = i64::from(insn.immediate);
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.network_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..2_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketNetworkLoad32BeAbs => {
                    let offset = i64::from(insn.immediate);
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.network_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..4_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketNetworkLoad8Ind => {
                    let offset = self.read(BpfRegister::decode(u8::try_from(insn.immediate).map_err(|_| error!(InvalidData, "packet offset names no register"))?)?)?.to_signed();
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.network_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..1_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketNetworkLoad16BeInd => {
                    let offset = self.read(BpfRegister::decode(u8::try_from(insn.immediate).map_err(|_| error!(InvalidData, "packet offset names no register"))?)?)?.to_signed();
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.network_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..2_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketNetworkLoad32BeInd => {
                    let offset = self.read(BpfRegister::decode(u8::try_from(insn.immediate).map_err(|_| error!(InvalidData, "packet offset names no register"))?)?)?.to_signed();
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet read has no execution context"))?;
                    let start = Some(context.network_start).and_then(|origin| origin.bytes.checked_add_signed(offset));
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..4_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(destination, value)?;
                }
                Shape::PacketDataStart => {
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet boundary has no execution context"))?;
                    let value = context.storage.address.value.checked_add(context.data_start.bytes)
                        .ok_or_else(|| error!(InvalidInput, "packet boundary overflows"))?;
                    let identity = context.identity;
                    self.write(destination, value)?;
                    self.provenance[destination.index()] = Some(identity);
                }
                Shape::PacketDataEnd => {
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(source)? } })
                        .ok_or_else(|| error!(InvalidInput, "packet boundary has no execution context"))?;
                    let value = context.storage.address.value.checked_add(context.storage.bytes.len() as u64)
                        .ok_or_else(|| error!(InvalidInput, "packet boundary overflows"))?;
                    let identity = context.identity;
                    self.write(destination, value)?;
                    self.provenance[destination.index()] = Some(identity);
                }
                Shape::LinuxLoad8Abs => {
                    let offset = insn.immediate;
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(BpfRegister::R6)? } })
                        .ok_or_else(|| error!(InvalidInput, "Linux packet load has no skb execution context"))?;
                    let start = packet::linux_position(packet::LinuxPosition { context, offset });
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..1_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(BpfRegister::R0, value)?;
                }
                Shape::LinuxLoad16BeAbs => {
                    let offset = insn.immediate;
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(BpfRegister::R6)? } })
                        .ok_or_else(|| error!(InvalidInput, "Linux packet load has no skb execution context"))?;
                    let start = packet::linux_position(packet::LinuxPosition { context, offset });
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..2_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(BpfRegister::R0, value)?;
                }
                Shape::LinuxLoad32BeAbs => {
                    let offset = insn.immediate;
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(BpfRegister::R6)? } })
                        .ok_or_else(|| error!(InvalidInput, "Linux packet load has no skb execution context"))?;
                    let start = packet::linux_position(packet::LinuxPosition { context, offset });
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..4_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(BpfRegister::R0, value)?;
                }
                Shape::LinuxLoad8Ind => {
                    let offset = low(self.read(source)?).wrapping_add(insn.immediate as u32) as i32;
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(BpfRegister::R6)? } })
                        .ok_or_else(|| error!(InvalidInput, "Linux packet load has no skb execution context"))?;
                    let start = packet::linux_position(packet::LinuxPosition { context, offset });
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..1_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(BpfRegister::R0, value)?;
                }
                Shape::LinuxLoad16BeInd => {
                    let offset = low(self.read(source)?).wrapping_add(insn.immediate as u32) as i32;
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(BpfRegister::R6)? } })
                        .ok_or_else(|| error!(InvalidInput, "Linux packet load has no skb execution context"))?;
                    let start = packet::linux_position(packet::LinuxPosition { context, offset });
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..2_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(BpfRegister::R0, value)?;
                }
                Shape::LinuxLoad32BeInd => {
                    let offset = low(self.read(source)?).wrapping_add(insn.immediate as u32) as i32;
                    let context = Environment::packet(self, Lookup { address: ContextAddress { value: self.read(BpfRegister::R6)? } })
                        .ok_or_else(|| error!(InvalidInput, "Linux packet load has no skb execution context"))?;
                    let start = packet::linux_position(packet::LinuxPosition { context, offset });
                    let mut value = 0_u64;
                    let mut readable = start.is_some();
                    for index in 0..4_u64 {
                        let byte = start.and_then(|start| start.checked_add(index)).and_then(|position| {
                            usize::try_from(position).ok().and_then(|position| context.storage.bytes.get(position)).copied()
                                .or_else(|| context.fragments.iter().find_map(|fragment| {
                                    position.checked_sub(fragment.offset.bytes)
                                        .and_then(|position| usize::try_from(position).ok())
                                        .and_then(|position| fragment.storage.bytes.get(position)).copied()
                                }))
                        });
                        readable &= byte.is_some();
                        value = (value << 8) | u64::from(byte.unwrap_or(0));
                    }
                    if !readable {
                        self.write(BpfRegister::R0, 0)?;
                        return Ok(0);
                    }
                    self.write(BpfRegister::R0, value)?;
                }
                Shape::Atomic { width } => {
                    self.atomically(
                        atomic(insn.immediate)?,
                        destination,
                        source,
                        insn.offset,
                        width,
                    )?;
                }
                Shape::Call => {
                    if depth == DEPTH {
                        bail!(
                            StorageFull,
                            "a run called past the {depth} frames it holds"
                        )
                    }
                    let Some(here) = u32::try_from_usize(slot) else {
                        bail!(
                            InvalidData,
                            "a run reached a slot no program can name"
                        )
                    };
                    let entered = self.landing(here, insn.immediate)?;
                    let mut preserved = [0; PRESERVED_REGISTERS];
                    for (slot, name) in
                        preserved.iter_mut().zip(PRESERVED_REGISTER_NAMES)
                    {
                        *slot = self.read(name)?;
                    }
                    let frame =
                        self.returns.get_mut(depth).ok_or_else(|| {
                            error!(StorageFull, "a run called past its frames")
                        })?;
                    *frame = Return {
                        pointer: self.pointer,
                        slot: here.saturating_add(u32::ONE),
                        preserved,
                        provenance: [
                            self.provenance[BpfRegister::R6.index()],
                            self.provenance[BpfRegister::R7.index()],
                            self.provenance[BpfRegister::R8.index()],
                            self.provenance[BpfRegister::R9.index()],
                        ],
                    };
                    depth += 1;
                    self.pointer = self
                        .pointer
                        .checked_sub(u64::from(self.options.frame_bytes))
                        .ok_or_else(|| {
                            error!(OutOfMemory, "the guest stack ran out")
                        })?;
                    slot = entered.to_usize();
                    continue;
                }
                Shape::HostCall {
                    source: ordinal_source,
                } => {
                    let ordinal = match ordinal_source {
                        HostCallSource::Immediate => {
                            u32::try_from(insn.immediate).map_err(|_| {
                                error!(
                                    Unsupported,
                                    "no host call {}", insn.immediate
                                )
                            })?
                        }
                        HostCallSource::Register => u32::try_from(
                            self.read(destination)?,
                        )
                        .map_err(|_| {
                            error!(
                                Unsupported,
                                "the host call ordinal exceeds one word"
                            )
                        })?,
                    };
                    self.handshake(ordinal)?;
                    if self.helper.is_some()
                        && self.unwind_helper == Some(ordinal)
                        && self.read(BpfRegister::R0)? == 0
                    {
                        return Ok(0);
                    }
                }
                Shape::Continuation => bail!(
                    InvalidData,
                    "a run reached the upper half of a wide constant"
                ),
                Shape::Leave => {
                    if depth == 0 {
                        return Ok(low(self.read(BpfRegister::R0)?));
                    }
                    depth -= 1;
                    let frame =
                        self.returns.get(depth).copied().ok_or_else(|| {
                            error!(StorageFull, "a run left a frame it has not")
                        })?;
                    self.pointer = frame.pointer;
                    for (held, name) in
                        frame.preserved.iter().zip(PRESERVED_REGISTER_NAMES)
                    {
                        self.write(name, *held)?;
                    }
                    for (identity, name) in frame.provenance.into_iter().zip(PRESERVED_REGISTER_NAMES) {
                        self.provenance[name.index()] = identity;
                    }
                    slot = frame.slot.to_usize();
                    continue;
                }
                Shape::Load { signed, width } => {
                    let value = self.peek(source, insn.offset, width)?;
                    let identity = if width == 8 && self.provenance[source.index()].is_none() {
                        let address = self.cell(source, insn.offset, width)?;
                        self.stored_pointers.iter().flatten().find(|pointer| pointer.address == address)
                            .map(|pointer| pointer.identity)
                    } else { None };
                    let value = if signed {
                        widened(value, width)?
                    } else {
                        value
                    };
                    self.write(destination, value)?;
                    self.provenance[destination.index()] = identity;
                }
                Shape::Extend { bits, wide } => {
                    let value = self.read(source)?;
                    let value = extended(value, bits, wide)?;
                    self.write(destination, value)?;
                }
                Shape::Operate {
                    operation,
                    register,
                    signed,
                    wide,
                } => {
                    let left = self.read(destination)?;
                    let right = if register {
                        self.read(source)?
                    } else {
                        immediate
                    };
                    let value = operate(operation, wide, signed, left, right)?;
                    let identity = match (operation, wide, register) {
                        (OP_MOV, true, true) => self.provenance[source.index()],
                        (OP_ADD | OP_SUB, true, _) => self.provenance[destination.index()]
                            .filter(|identity| self.packets.iter().any(|context| {
                                context.identity == *identity
                                    && value >= context.storage.address.value
                                    && value - context.storage.address.value <= context.storage.bytes.len() as u64
                            })),
                        _ => None,
                    };
                    self.write(destination, value)?;
                    self.provenance[destination.index()] = identity;
                }
                Shape::Store { width } => {
                    let value = self.read(source)?;
                    self.poke(destination, insn.offset, width, value)?;
                    if width == 8 {
                        if let Some(identity) = self.provenance[source.index()] {
                            let address = self.cell(destination, insn.offset, width)?;
                            let vacant = self.stored_pointers.iter_mut().find(|pointer| pointer.is_none())
                                .ok_or_else(|| error!(StorageFull, "packet pointer storage identities exceed the arena"))?;
                            *vacant = Some(StoredPointer { address, identity });
                        }
                    }
                }
                Shape::StoreImmediate { width } => {
                    self.poke(destination, insn.offset, width, immediate)?;
                }
                Shape::Swap { bits, order } => {
                    let value = self.read(destination)?;
                    let value = swapped(value, bits, order)?;
                    self.write(destination, value)?;
                }
                Shape::Transfer {
                    distance,
                    operation,
                    register,
                    wide,
                } => {
                    let left = self.read(destination)?;
                    let right = if register {
                        self.read(source)?
                    } else {
                        immediate
                    };
                    if taken(operation, wide, left, right)? {
                        let displacement = match distance {
                            TransferDistance::Offset => i64::from(insn.offset),
                            TransferDistance::Immediate => {
                                i64::from(insn.immediate)
                            }
                        };
                        let Some(next) = i64::try_from_usize(slot)
                            .and_then(|slot| slot.checked_add(displacement))
                            .and_then(|next| next.checked_add(i64::ONE))
                        else {
                            bail!(InvalidData, "a transfer left the program")
                        };
                        slot = usize::try_from(next).map_err(|_| {
                            error!(InvalidData, "a transfer left the program")
                        })?;
                        continue;
                    }
                }
                Shape::Wide => {
                    let upper =
                        self.instructions().get(slot + 1).copied().ok_or_else(
                            || {
                                error!(
                                    InvalidData,
                                    "a wide constant lost its upper half"
                                )
                            },
                        )?;
                    if shape(upper)? != Shape::Continuation {
                        bail!(
                            InvalidData,
                            "a wide constant is not followed by its upper half"
                        )
                    }
                    let value = u64::from(insn.immediate.to_unsigned())
                        | (u64::from(upper.immediate.to_unsigned())
                            << u32::BITS);
                    self.write(destination, value)?;
                    slot += 1;
                }
            }
            slot += 1;
        }
    }

    /// Serves the host calls a run in this process can be served here.
    ///
    /// Everything else is refused, because a host call is a service of
    /// whatever stands above this machine and inventing one here would be
    /// answering for a host that never agreed to it.
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        let Calling {
            ordinal,
            arguments: _,
            answers,
        } = calling;
        let id = u8::try_from(ordinal)
            .ok()
            .and_then(syscall::by_id)
            .map(|descriptor| descriptor.id())
            .ok_or_else(|| error!(Unsupported, "no host call {ordinal}"))?;
        match id {
            Id::TimeSleepRaw => {
                if let Some(slot) = answers.first_mut() {
                    *slot = 0;
                }
                Ok(answers.len().min(1))
            }
            id => bail!(Unsupported, "this runtime serves no {id:?}"),
        }
    }
}

impl<const REGISTERS: usize, const STEPS: usize, const DEPTH: usize> Emitter
    for UbpfMachine<'_, REGISTERS, STEPS, DEPTH>
{
    type Emit = Selected;

    const REGISTERS: usize = REGISTERS;

    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { into, opcode } = selecting;
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for one PolyASM instruction"
            )
        };
        *slot = match opcode {
            OpCode::Nop(_operands) => Selected {
                operation: u32::from(Opcode::Nop.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Ret(_operands) => Selected {
                operation: u32::from(Opcode::Ret.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Call(operands) => Selected {
                operation: u32::from(Opcode::Call.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: Some(operands.record),
                pc: 0,
            },
            OpCode::Call1(operands) => Selected {
                operation: u32::from(Opcode::Call1.tag()),
                registers: [
                    operands.argument0.register.number(),
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: Some(operands.record),
                pc: 0,
            },
            OpCode::Call2(operands) => Selected {
                operation: u32::from(Opcode::Call2.tag()),
                registers: [
                    operands.argument0.register.number(),
                    operands.argument1.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: Some(operands.record),
                pc: 0,
            },
            OpCode::Call3(operands) => Selected {
                operation: u32::from(Opcode::Call3.tag()),
                registers: [
                    operands.argument0.register.number(),
                    operands.argument1.register.number(),
                    operands.argument2.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: Some(operands.record),
                pc: 0,
            },
            OpCode::Call4(operands) => Selected {
                operation: u32::from(Opcode::Call4.tag()),
                registers: [
                    operands.argument0.register.number(),
                    operands.argument1.register.number(),
                    operands.argument2.register.number(),
                    operands.argument3.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: Some(operands.record),
                pc: 0,
            },
            OpCode::CallIndirect(operands) => Selected {
                operation: u32::from(Opcode::CallIndirect.tag()),
                registers: [operands.target.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Jump(operands) => Selected {
                operation: u32::from(Opcode::Jump.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIf(operands) => Selected {
                operation: u32::from(Opcode::BrIf.tag()),
                registers: [
                    operands.condition.register.number(),
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfNot(operands) => Selected {
                operation: u32::from(Opcode::BrIfNot.tag()),
                registers: [
                    operands.condition.register.number(),
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXeq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXneq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslt32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslteq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXult32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXulteq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXeq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXneq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslt64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslteq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXult64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXulteq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXeq32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXeq32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXneq32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXneq32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslt32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslt32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgt32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgt32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslteq32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslteq32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgteq32I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq32I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgteq32I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXult32U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult32U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXult32U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXulteq32U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq32U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXulteq32U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugt32U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt32U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugt32U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugteq32U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq32U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugteq32U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXeq64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXeq64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXeq64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXneq64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXneq64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXneq64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslt64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslt64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslt64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgt64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgt64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslteq64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXslteq64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXslteq64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgteq64I8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq64I8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgteq64I32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(i32::from_ne_bytes(
                    operands.rhs.to_ne_bytes(),
                )),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXult64U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult64U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXult64U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXult64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXulteq64U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq64U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXulteq64U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXulteq64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugt64U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt64U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugt64U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugteq64U8(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq64U8.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugteq64U32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.rhs),
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrTable32(operands) => Selected {
                operation: u32::from(Opcode::BrTable32.tag()),
                registers: [operands.index.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmov(operands) => Selected {
                operation: u32::from(Opcode::Xmov.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xzero(operands) => Selected {
                operation: u32::from(Opcode::Xzero.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xone(operands) => Selected {
                operation: u32::from(Opcode::Xone.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xconst8(operands) => Selected {
                operation: u32::from(Opcode::Xconst8.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xconst16(operands) => Selected {
                operation: u32::from(Opcode::Xconst16.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xconst32(operands) => Selected {
                operation: u32::from(Opcode::Xconst32.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xconst64(operands) => Selected {
                operation: u32::from(Opcode::Xconst64.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xadd32(operands) => Selected {
                operation: u32::from(Opcode::Xadd32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xadd32U8(operands) => Selected {
                operation: u32::from(Opcode::Xadd32U8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xadd32U32(operands) => Selected {
                operation: u32::from(Opcode::Xadd32U32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xadd64(operands) => Selected {
                operation: u32::from(Opcode::Xadd64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xadd64U8(operands) => Selected {
                operation: u32::from(Opcode::Xadd64U8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xadd64U32(operands) => Selected {
                operation: u32::from(Opcode::Xadd64U32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmadd32(operands) => Selected {
                operation: u32::from(Opcode::Xmadd32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    operands.addend.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmadd64(operands) => Selected {
                operation: u32::from(Opcode::Xmadd64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    operands.addend.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xsub32(operands) => Selected {
                operation: u32::from(Opcode::Xsub32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xsub32U8(operands) => Selected {
                operation: u32::from(Opcode::Xsub32U8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xsub32U32(operands) => Selected {
                operation: u32::from(Opcode::Xsub32U32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xsub64(operands) => Selected {
                operation: u32::from(Opcode::Xsub64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xsub64U8(operands) => Selected {
                operation: u32::from(Opcode::Xsub64U8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xsub64U32(operands) => Selected {
                operation: u32::from(Opcode::Xsub64U32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XMul32(operands) => Selected {
                operation: u32::from(Opcode::XMul32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmul32S8(operands) => Selected {
                operation: u32::from(Opcode::Xmul32S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmul32S32(operands) => Selected {
                operation: u32::from(Opcode::Xmul32S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XMul64(operands) => Selected {
                operation: u32::from(Opcode::XMul64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmul64S8(operands) => Selected {
                operation: u32::from(Opcode::Xmul64S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmul64S32(operands) => Selected {
                operation: u32::from(Opcode::Xmul64S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xctz32(operands) => Selected {
                operation: u32::from(Opcode::Xctz32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xctz64(operands) => Selected {
                operation: u32::from(Opcode::Xctz64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xclz32(operands) => Selected {
                operation: u32::from(Opcode::Xclz32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xclz64(operands) => Selected {
                operation: u32::from(Opcode::Xclz64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xpopcnt32(operands) => Selected {
                operation: u32::from(Opcode::Xpopcnt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xpopcnt64(operands) => Selected {
                operation: u32::from(Opcode::Xpopcnt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xrotl32(operands) => Selected {
                operation: u32::from(Opcode::Xrotl32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xrotl64(operands) => Selected {
                operation: u32::from(Opcode::Xrotl64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xrotr32(operands) => Selected {
                operation: u32::from(Opcode::Xrotr32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xrotr64(operands) => Selected {
                operation: u32::from(Opcode::Xrotr64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshl32(operands) => Selected {
                operation: u32::from(Opcode::Xshl32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshr32S(operands) => Selected {
                operation: u32::from(Opcode::Xshr32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshr32U(operands) => Selected {
                operation: u32::from(Opcode::Xshr32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshl64(operands) => Selected {
                operation: u32::from(Opcode::Xshl64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshr64S(operands) => Selected {
                operation: u32::from(Opcode::Xshr64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshr64U(operands) => Selected {
                operation: u32::from(Opcode::Xshr64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshl32U6(operands) => Selected {
                operation: u32::from(Opcode::Xshl32U6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshr32SU6(operands) => Selected {
                operation: u32::from(Opcode::Xshr32SU6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshr32UU6(operands) => Selected {
                operation: u32::from(Opcode::Xshr32UU6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshl64U6(operands) => Selected {
                operation: u32::from(Opcode::Xshl64U6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshr64SU6(operands) => Selected {
                operation: u32::from(Opcode::Xshr64SU6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xshr64UU6(operands) => Selected {
                operation: u32::from(Opcode::Xshr64UU6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xneg32(operands) => Selected {
                operation: u32::from(Opcode::Xneg32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xneg64(operands) => Selected {
                operation: u32::from(Opcode::Xneg64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xeq64(operands) => Selected {
                operation: u32::from(Opcode::Xeq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xneq64(operands) => Selected {
                operation: u32::from(Opcode::Xneq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xslt64(operands) => Selected {
                operation: u32::from(Opcode::Xslt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xslteq64(operands) => Selected {
                operation: u32::from(Opcode::Xslteq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xult64(operands) => Selected {
                operation: u32::from(Opcode::Xult64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xulteq64(operands) => Selected {
                operation: u32::from(Opcode::Xulteq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xeq32(operands) => Selected {
                operation: u32::from(Opcode::Xeq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xneq32(operands) => Selected {
                operation: u32::from(Opcode::Xneq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xslt32(operands) => Selected {
                operation: u32::from(Opcode::Xslt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xslteq32(operands) => Selected {
                operation: u32::from(Opcode::Xslteq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xult32(operands) => Selected {
                operation: u32::from(Opcode::Xult32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xulteq32(operands) => Selected {
                operation: u32::from(Opcode::Xulteq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8U32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8S32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeU32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeS32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeO32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad64LeO32(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore8O32(operands) => Selected {
                operation: u32::from(Opcode::XStore8O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore16LeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore32LeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore64LeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8U32Z(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8S32Z(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeU32Z(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeS32Z(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeZ(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad64LeZ(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore8Z(operands) => Selected {
                operation: u32::from(Opcode::XStore8Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore16LeZ(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore32LeZ(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore64LeZ(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8U32G32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8S32G32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeU32G32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeS32G32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeG32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad64LeG32(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore8G32(operands) => Selected {
                operation: u32::from(Opcode::XStore8G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore16LeG32(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore32LeG32(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore64LeG32(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8U32G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8S32G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeU32G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeS32G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeG32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeG32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad64LeG32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeG32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore8G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XStore8G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore16LeG32Bne(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeG32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore32LeG32Bne(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeG32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore64LeG32Bne(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeG32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PushFrame(_operands) => Selected {
                operation: u32::from(Opcode::PushFrame.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PopFrame(_operands) => Selected {
                operation: u32::from(Opcode::PopFrame.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PushFrameSave(operands) => Selected {
                operation: u32::from(Opcode::PushFrameSave.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands
                    .extent
                    .map(::core::num::NonZeroU32::get)
                    .unwrap_or(0),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PopFrameRestore(operands) => Selected {
                operation: u32::from(Opcode::PopFrameRestore.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands
                    .extent
                    .map(::core::num::NonZeroU32::get)
                    .unwrap_or(0),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::StackAlloc32(operands) => Selected {
                operation: u32::from(Opcode::StackAlloc32.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.word,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::StackFree32(operands) => Selected {
                operation: u32::from(Opcode::StackFree32.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.word,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Zext8(operands) => Selected {
                operation: u32::from(Opcode::Zext8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Zext16(operands) => Selected {
                operation: u32::from(Opcode::Zext16.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Zext32(operands) => Selected {
                operation: u32::from(Opcode::Zext32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Sext8(operands) => Selected {
                operation: u32::from(Opcode::Sext8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Sext16(operands) => Selected {
                operation: u32::from(Opcode::Sext16.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Sext32(operands) => Selected {
                operation: u32::from(Opcode::Sext32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XAbs32(operands) => Selected {
                operation: u32::from(Opcode::XAbs32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XAbs64(operands) => Selected {
                operation: u32::from(Opcode::XAbs64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XDiv32S(operands) => Selected {
                operation: u32::from(Opcode::XDiv32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XDiv64S(operands) => Selected {
                operation: u32::from(Opcode::XDiv64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XDiv32U(operands) => Selected {
                operation: u32::from(Opcode::XDiv32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XDiv64U(operands) => Selected {
                operation: u32::from(Opcode::XDiv64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XRem32S(operands) => Selected {
                operation: u32::from(Opcode::XRem32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XRem64S(operands) => Selected {
                operation: u32::from(Opcode::XRem64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XRem32U(operands) => Selected {
                operation: u32::from(Opcode::XRem32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XRem64U(operands) => Selected {
                operation: u32::from(Opcode::XRem64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XBand32(operands) => Selected {
                operation: u32::from(Opcode::XBand32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xband32S8(operands) => Selected {
                operation: u32::from(Opcode::Xband32S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xband32S32(operands) => Selected {
                operation: u32::from(Opcode::Xband32S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XBand64(operands) => Selected {
                operation: u32::from(Opcode::XBand64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xband64S8(operands) => Selected {
                operation: u32::from(Opcode::Xband64S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xband64S32(operands) => Selected {
                operation: u32::from(Opcode::Xband64S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XBor32(operands) => Selected {
                operation: u32::from(Opcode::XBor32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xbor32S8(operands) => Selected {
                operation: u32::from(Opcode::Xbor32S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xbor32S32(operands) => Selected {
                operation: u32::from(Opcode::Xbor32S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XBor64(operands) => Selected {
                operation: u32::from(Opcode::XBor64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xbor64S8(operands) => Selected {
                operation: u32::from(Opcode::Xbor64S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xbor64S32(operands) => Selected {
                operation: u32::from(Opcode::Xbor64S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XBxor32(operands) => Selected {
                operation: u32::from(Opcode::XBxor32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xbxor32S8(operands) => Selected {
                operation: u32::from(Opcode::Xbxor32S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xbxor32S32(operands) => Selected {
                operation: u32::from(Opcode::Xbxor32S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XBxor64(operands) => Selected {
                operation: u32::from(Opcode::XBxor64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xbxor64S8(operands) => Selected {
                operation: u32::from(Opcode::Xbxor64S8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xbxor64S32(operands) => Selected {
                operation: u32::from(Opcode::Xbxor64S32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.immediate,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XBnot32(operands) => Selected {
                operation: u32::from(Opcode::XBnot32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XBnot64(operands) => Selected {
                operation: u32::from(Opcode::XBnot64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmin32U(operands) => Selected {
                operation: u32::from(Opcode::Xmin32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmin32S(operands) => Selected {
                operation: u32::from(Opcode::Xmin32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmax32U(operands) => Selected {
                operation: u32::from(Opcode::Xmax32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmax32S(operands) => Selected {
                operation: u32::from(Opcode::Xmax32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmin64U(operands) => Selected {
                operation: u32::from(Opcode::Xmin64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmin64S(operands) => Selected {
                operation: u32::from(Opcode::Xmin64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmax64U(operands) => Selected {
                operation: u32::from(Opcode::Xmax64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xmax64S(operands) => Selected {
                operation: u32::from(Opcode::Xmax64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XSelect32(operands) => Selected {
                operation: u32::from(Opcode::XSelect32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.condition.register.number(),
                    operands.if_true.register.number(),
                    operands.if_false.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XSelect64(operands) => Selected {
                operation: u32::from(Opcode::XSelect64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.condition.register.number(),
                    operands.if_true.register.number(),
                    operands.if_false.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Trap(operands) => Selected {
                operation: u32::from(Opcode::Trap.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: operands.site,
            },
            OpCode::CallIndirectHost(operands) => Selected {
                operation: u32::from(Opcode::CallIndirectHost.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: u32::from(operands.syscall),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xpcadd(operands) => Selected {
                operation: u32::from(Opcode::Xpcadd.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.address,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XmovFp(operands) => Selected {
                operation: u32::from(Opcode::XmovFp.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XmovLr(operands) => Selected {
                operation: u32::from(Opcode::XmovLr.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Bswap32(operands) => Selected {
                operation: u32::from(Opcode::Bswap32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Bswap64(operands) => Selected {
                operation: u32::from(Opcode::Bswap64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xadd32UoverflowTrap(operands) => Selected {
                operation: u32::from(Opcode::Xadd32UoverflowTrap.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xadd64UoverflowTrap(operands) => Selected {
                operation: u32::from(Opcode::Xadd64UoverflowTrap.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XMulHi64S(operands) => Selected {
                operation: u32::from(Opcode::XMulHi64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XMulHi64U(operands) => Selected {
                operation: u32::from(Opcode::XMulHi64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xbmask32(operands) => Selected {
                operation: u32::from(Opcode::Xbmask32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xbmask64(operands) => Selected {
                operation: u32::from(Opcode::Xbmask64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16BeU32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16BeU32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16BeS32O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16BeS32O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32BeO32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad64BeO32(operands) => Selected {
                operation: u32::from(Opcode::XLoad64BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore16BeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore16BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore32BeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore32BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore64BeO32(operands) => Selected {
                operation: u32::from(Opcode::XStore64BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fload32BeO32(operands) => Selected {
                operation: u32::from(Opcode::Fload32BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fload64BeO32(operands) => Selected {
                operation: u32::from(Opcode::Fload64BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fstore32BeO32(operands) => Selected {
                operation: u32::from(Opcode::Fstore32BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fstore64BeO32(operands) => Selected {
                operation: u32::from(Opcode::Fstore64BeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fload32LeO32(operands) => Selected {
                operation: u32::from(Opcode::Fload32LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fload64LeO32(operands) => Selected {
                operation: u32::from(Opcode::Fload64LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fstore32LeO32(operands) => Selected {
                operation: u32::from(Opcode::Fstore32LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fstore64LeO32(operands) => Selected {
                operation: u32::from(Opcode::Fstore64LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fload32LeZ(operands) => Selected {
                operation: u32::from(Opcode::Fload32LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fload64LeZ(operands) => Selected {
                operation: u32::from(Opcode::Fload64LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fstore32LeZ(operands) => Selected {
                operation: u32::from(Opcode::Fstore32LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fstore64LeZ(operands) => Selected {
                operation: u32::from(Opcode::Fstore64LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fload32LeG32(operands) => Selected {
                operation: u32::from(Opcode::Fload32LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fload64LeG32(operands) => Selected {
                operation: u32::from(Opcode::Fload64LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fstore32LeG32(operands) => Selected {
                operation: u32::from(Opcode::Fstore32LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fstore64LeG32(operands) => Selected {
                operation: u32::from(Opcode::Fstore64LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VLoad128O32(operands) => Selected {
                operation: u32::from(Opcode::VLoad128O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Vstore128LeO32(operands) => Selected {
                operation: u32::from(Opcode::Vstore128LeO32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VLoad128Z(operands) => Selected {
                operation: u32::from(Opcode::VLoad128Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Vstore128LeZ(operands) => Selected {
                operation: u32::from(Opcode::Vstore128LeZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VLoad128G32(operands) => Selected {
                operation: u32::from(Opcode::VLoad128G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Vstore128LeG32(operands) => Selected {
                operation: u32::from(Opcode::Vstore128LeG32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fmov(operands) => Selected {
                operation: u32::from(Opcode::Fmov.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Vmov(operands) => Selected {
                operation: u32::from(Opcode::Vmov.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::BitcastIntFromFloat32(operands) => Selected {
                operation: u32::from(Opcode::BitcastIntFromFloat32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::BitcastIntFromFloat64(operands) => Selected {
                operation: u32::from(Opcode::BitcastIntFromFloat64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::BitcastFloatFromInt32(operands) => Selected {
                operation: u32::from(Opcode::BitcastFloatFromInt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::BitcastFloatFromInt64(operands) => Selected {
                operation: u32::from(Opcode::BitcastFloatFromInt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::FConst32(operands) => Selected {
                operation: u32::from(Opcode::FConst32.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.value),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::FConst64(operands) => Selected {
                operation: u32::from(Opcode::FConst64.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: i64::from(operands.immediate),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Feq32(operands) => Selected {
                operation: u32::from(Opcode::Feq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fneq32(operands) => Selected {
                operation: u32::from(Opcode::Fneq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Flt32(operands) => Selected {
                operation: u32::from(Opcode::Flt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Flteq32(operands) => Selected {
                operation: u32::from(Opcode::Flteq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Feq64(operands) => Selected {
                operation: u32::from(Opcode::Feq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fneq64(operands) => Selected {
                operation: u32::from(Opcode::Fneq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Flt64(operands) => Selected {
                operation: u32::from(Opcode::Flt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Flteq64(operands) => Selected {
                operation: u32::from(Opcode::Flteq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::FSelect32(operands) => Selected {
                operation: u32::from(Opcode::FSelect32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.condition.register.number(),
                    operands.if_true.register.number(),
                    operands.if_false.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::FSelect64(operands) => Selected {
                operation: u32::from(Opcode::FSelect64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.condition.register.number(),
                    operands.if_true.register.number(),
                    operands.if_false.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::F32FromF64(operands) => Selected {
                operation: u32::from(Opcode::F32FromF64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::F64FromF32(operands) => Selected {
                operation: u32::from(Opcode::F64FromF32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::F32FromX32S(operands) => Selected {
                operation: u32::from(Opcode::F32FromX32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::F32FromX32U(operands) => Selected {
                operation: u32::from(Opcode::F32FromX32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::F32FromX64S(operands) => Selected {
                operation: u32::from(Opcode::F32FromX64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::F32FromX64U(operands) => Selected {
                operation: u32::from(Opcode::F32FromX64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::F64FromX32S(operands) => Selected {
                operation: u32::from(Opcode::F64FromX32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::F64FromX32U(operands) => Selected {
                operation: u32::from(Opcode::F64FromX32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::F64FromX64S(operands) => Selected {
                operation: u32::from(Opcode::F64FromX64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::F64FromX64U(operands) => Selected {
                operation: u32::from(Opcode::F64FromX64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X32FromF32S(operands) => Selected {
                operation: u32::from(Opcode::X32FromF32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X32FromF32U(operands) => Selected {
                operation: u32::from(Opcode::X32FromF32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X32FromF64S(operands) => Selected {
                operation: u32::from(Opcode::X32FromF64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X32FromF64U(operands) => Selected {
                operation: u32::from(Opcode::X32FromF64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X64FromF32S(operands) => Selected {
                operation: u32::from(Opcode::X64FromF32S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X64FromF32U(operands) => Selected {
                operation: u32::from(Opcode::X64FromF32U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X64FromF64S(operands) => Selected {
                operation: u32::from(Opcode::X64FromF64S.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X64FromF64U(operands) => Selected {
                operation: u32::from(Opcode::X64FromF64U.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X32FromF32SSat(operands) => Selected {
                operation: u32::from(Opcode::X32FromF32SSat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X32FromF32USat(operands) => Selected {
                operation: u32::from(Opcode::X32FromF32USat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X32FromF64SSat(operands) => Selected {
                operation: u32::from(Opcode::X32FromF64SSat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X32FromF64USat(operands) => Selected {
                operation: u32::from(Opcode::X32FromF64USat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X64FromF32SSat(operands) => Selected {
                operation: u32::from(Opcode::X64FromF32SSat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X64FromF32USat(operands) => Selected {
                operation: u32::from(Opcode::X64FromF32USat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X64FromF64SSat(operands) => Selected {
                operation: u32::from(Opcode::X64FromF64SSat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::X64FromF64USat(operands) => Selected {
                operation: u32::from(Opcode::X64FromF64USat.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::FCopySign32(operands) => Selected {
                operation: u32::from(Opcode::FCopySign32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::FCopySign64(operands) => Selected {
                operation: u32::from(Opcode::FCopySign64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fadd32(operands) => Selected {
                operation: u32::from(Opcode::Fadd32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fsub32(operands) => Selected {
                operation: u32::from(Opcode::Fsub32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fmul32(operands) => Selected {
                operation: u32::from(Opcode::Fmul32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fdiv32(operands) => Selected {
                operation: u32::from(Opcode::Fdiv32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fmaximum32(operands) => Selected {
                operation: u32::from(Opcode::Fmaximum32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fminimum32(operands) => Selected {
                operation: u32::from(Opcode::Fminimum32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Ftrunc32(operands) => Selected {
                operation: u32::from(Opcode::Ftrunc32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Ffloor32(operands) => Selected {
                operation: u32::from(Opcode::Ffloor32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fceil32(operands) => Selected {
                operation: u32::from(Opcode::Fceil32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fnearest32(operands) => Selected {
                operation: u32::from(Opcode::Fnearest32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fsqrt32(operands) => Selected {
                operation: u32::from(Opcode::Fsqrt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fneg32(operands) => Selected {
                operation: u32::from(Opcode::Fneg32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fabs32(operands) => Selected {
                operation: u32::from(Opcode::Fabs32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fadd64(operands) => Selected {
                operation: u32::from(Opcode::Fadd64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fsub64(operands) => Selected {
                operation: u32::from(Opcode::Fsub64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fmul64(operands) => Selected {
                operation: u32::from(Opcode::Fmul64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fdiv64(operands) => Selected {
                operation: u32::from(Opcode::Fdiv64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fmaximum64(operands) => Selected {
                operation: u32::from(Opcode::Fmaximum64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fminimum64(operands) => Selected {
                operation: u32::from(Opcode::Fminimum64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Ftrunc64(operands) => Selected {
                operation: u32::from(Opcode::Ftrunc64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Ffloor64(operands) => Selected {
                operation: u32::from(Opcode::Ffloor64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fceil64(operands) => Selected {
                operation: u32::from(Opcode::Fceil64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fnearest64(operands) => Selected {
                operation: u32::from(Opcode::Fnearest64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fsqrt64(operands) => Selected {
                operation: u32::from(Opcode::Fsqrt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fneg64(operands) => Selected {
                operation: u32::from(Opcode::Fneg64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Fabs64(operands) => Selected {
                operation: u32::from(Opcode::Fabs64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Vconst128(operands) => Selected {
                operation: u32::from(Opcode::Vconst128.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VLoad8x8SZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad8x8SZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VLoad8x8UZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad8x8UZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VLoad16x4LeSZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad16x4LeSZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VLoad16x4LeUZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad16x4LeUZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VLoad32x2LeSZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad32x2LeSZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VLoad32x2LeUZ(operands) => Selected {
                operation: u32::from(Opcode::VLoad32x2LeUZ.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XExtractV8x16(operands) => Selected {
                operation: u32::from(Opcode::XExtractV8x16.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XExtractV16x8(operands) => Selected {
                operation: u32::from(Opcode::XExtractV16x8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XExtractV32x4(operands) => Selected {
                operation: u32::from(Opcode::XExtractV32x4.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XExtractV64x2(operands) => Selected {
                operation: u32::from(Opcode::XExtractV64x2.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::FExtractV32x4(operands) => Selected {
                operation: u32::from(Opcode::FExtractV32x4.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::FExtractV64x2(operands) => Selected {
                operation: u32::from(Opcode::FExtractV64x2.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.immediate),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VInsertX8(operands) => Selected {
                operation: u32::from(Opcode::VInsertX8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VInsertX16(operands) => Selected {
                operation: u32::from(Opcode::VInsertX16.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VInsertX32(operands) => Selected {
                operation: u32::from(Opcode::VInsertX32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VInsertX64(operands) => Selected {
                operation: u32::from(Opcode::VInsertX64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VInsertF32(operands) => Selected {
                operation: u32::from(Opcode::VInsertF32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VInsertF64(operands) => Selected {
                operation: u32::from(Opcode::VInsertF64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.lane_source.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: u32::from(operands.lane),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VShuffle(operands) => Selected {
                operation: u32::from(Opcode::VShuffle.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xadd128(operands) => Selected {
                operation: u32::from(Opcode::Xadd128.tag()),
                registers: [
                    operands.into_low.register.number(),
                    operands.into_high.register.number(),
                    operands.lhs_low.register.number(),
                    operands.lhs_high.register.number(),
                    operands.rhs_low.register.number(),
                    operands.rhs_high.register.number(),
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xsub128(operands) => Selected {
                operation: u32::from(Opcode::Xsub128.tag()),
                registers: [
                    operands.into_low.register.number(),
                    operands.into_high.register.number(),
                    operands.lhs_low.register.number(),
                    operands.lhs_high.register.number(),
                    operands.rhs_low.register.number(),
                    operands.rhs_high.register.number(),
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xwidemul64S(operands) => Selected {
                operation: u32::from(Opcode::Xwidemul64S.tag()),
                registers: [
                    operands.into_low.register.number(),
                    operands.into_high.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xwidemul64U(operands) => Selected {
                operation: u32::from(Opcode::Xwidemul64U.tag()),
                registers: [
                    operands.into_low.register.number(),
                    operands.into_high.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicLoadI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicLoadI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicLoadI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicLoadI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicLoadI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicLoadI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicLoadI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicLoadI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicStoreI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI8.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicStoreI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI16Little.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicStoreI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI16Big.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicStoreI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI32Little.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicStoreI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI32Big.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicStoreI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI64Little.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicStoreI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicStoreI64Big.tag()),
                registers: [
                    0,
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicCompareAndSwapI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicCompareAndSwapI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicCompareAndSwapI16Little(operands) => Selected {
                operation: u32::from(
                    Opcode::AtomicCompareAndSwapI16Little.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicCompareAndSwapI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicCompareAndSwapI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicCompareAndSwapI32Little(operands) => Selected {
                operation: u32::from(
                    Opcode::AtomicCompareAndSwapI32Little.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicCompareAndSwapI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicCompareAndSwapI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicCompareAndSwapI64Little(operands) => Selected {
                operation: u32::from(
                    Opcode::AtomicCompareAndSwapI64Little.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicCompareAndSwapI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicCompareAndSwapI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAddI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAddI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAddI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAddI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAddI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAddI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAddI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAddI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSubI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSubI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSubI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSubI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSubI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSubI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSubI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSubI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAndI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAndI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAndI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAndI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAndI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAndI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicAndI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicAndI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicNandI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicNandI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicNandI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicNandI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicNandI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicNandI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicNandI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicNandI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicOrI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicOrI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicOrI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicOrI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicOrI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicOrI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicOrI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicOrI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicXorI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicXorI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicXorI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicXorI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicXorI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicXorI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicXorI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicXorI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicExchangeI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicExchangeI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicExchangeI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicExchangeI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicExchangeI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicExchangeI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicExchangeI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicExchangeI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMinI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMinI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMinI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMinI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMinI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMinI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMinI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMinI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMaxI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMaxI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMaxI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMaxI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMaxI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMaxI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicSignedMaxI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicSignedMaxI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMinI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMinI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMinI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMinI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMinI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMinI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMinI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMinI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMaxI8(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI8.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMaxI16Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI16Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMaxI16Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI16Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMaxI32Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI32Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMaxI32Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI32Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMaxI64Little(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI64Little.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicUnsignedMaxI64Big(operands) => Selected {
                operation: u32::from(Opcode::AtomicUnsignedMaxI64Big.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.base.register.number(),
                    operands.operand.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::AtomicFence(_operands) => Selected {
                operation: u32::from(Opcode::AtomicFence.tag()),
                registers: [0, 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorSplat8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorSplat8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorLoadX128(operands) => Selected {
                operation: u32::from(Opcode::VectorLoadX128.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorStoreX128(operands) => Selected {
                operation: u32::from(Opcode::VectorStoreX128.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorCompareEq8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareEq8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorAndX128(operands) => Selected {
                operation: u32::from(Opcode::VectorAndX128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorOrX128(operands) => Selected {
                operation: u32::from(Opcode::VectorOrX128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorBitmask8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorBitmask8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorSwizzle8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorSwizzle8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShiftLeft8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftLeft8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShiftRightUnsigned8X128(operands) => Selected {
                operation: u32::from(
                    Opcode::VectorShiftRightUnsigned8X128.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShiftRightSigned8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftRightSigned8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShuffle8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorShuffle8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorCompareSlt8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareSlt8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorCompareSlteq8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareSlteq8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorCompareUlt8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareUlt8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorCompareUlteq8X128(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareUlteq8X128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorSplat8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorSplat8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorLoadX256(operands) => Selected {
                operation: u32::from(Opcode::VectorLoadX256.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorStoreX256(operands) => Selected {
                operation: u32::from(Opcode::VectorStoreX256.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorCompareEq8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareEq8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorAndX256(operands) => Selected {
                operation: u32::from(Opcode::VectorAndX256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorOrX256(operands) => Selected {
                operation: u32::from(Opcode::VectorOrX256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorBitmask8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorBitmask8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorSwizzle8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorSwizzle8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShiftLeft8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftLeft8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShiftRightUnsigned8X256(operands) => Selected {
                operation: u32::from(
                    Opcode::VectorShiftRightUnsigned8X256.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShiftRightSigned8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftRightSigned8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShuffle8X256(operands) => Selected {
                operation: u32::from(Opcode::VectorShuffle8X256.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorSplat8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorSplat8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorLoadX512(operands) => Selected {
                operation: u32::from(Opcode::VectorLoadX512.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorStoreX512(operands) => Selected {
                operation: u32::from(Opcode::VectorStoreX512.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorCompareEq8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorCompareEq8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorAndX512(operands) => Selected {
                operation: u32::from(Opcode::VectorAndX512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorOrX512(operands) => Selected {
                operation: u32::from(Opcode::VectorOrX512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorBitmask8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorBitmask8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorSwizzle8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorSwizzle8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShiftLeft8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftLeft8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShiftRightUnsigned8X512(operands) => Selected {
                operation: u32::from(
                    Opcode::VectorShiftRightUnsigned8X512.tag(),
                ),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShiftRightSigned8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorShiftRightSigned8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorShuffle8X512(operands) => Selected {
                operation: u32::from(Opcode::VectorShuffle8X512.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8U32O64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8S32O64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeU32O64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeS32O64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeO64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad64LeO64(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore8O64(operands) => Selected {
                operation: u32::from(Opcode::XStore8O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore16LeO64(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore32LeO64(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore64LeO64(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeO64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8U32G64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8S32G64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeU32G64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeS32G64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeG64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeG64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad64LeG64(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeG64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore8G64(operands) => Selected {
                operation: u32::from(Opcode::XStore8G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore16LeG64(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeG64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore32LeG64(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeG64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore64LeG64(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeG64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeS64O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeS64Z(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64Z.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeS64G32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64G32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeS64G32Bne(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64G32Bne.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeS64O64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64O64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeS64G64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64G64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.memory.register.number(),
                    operands.bound.register.number(),
                    operands.address.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: operands.displacement,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32BeS64O32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32BeS64O32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::VectorXorX128(operands) => Selected {
                operation: u32::from(Opcode::VectorXorX128.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8U32X32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8S32X32(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeU32X32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeS32X32(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeX32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeX32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad64LeX32(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeX32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeS64X32(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore8X32(operands) => Selected {
                operation: u32::from(Opcode::XStore8X32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore16LeX32(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeX32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore32LeX32(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeX32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore64LeX32(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeX32.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8U32X64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8U32X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad8S32X64(operands) => Selected {
                operation: u32::from(Opcode::XLoad8S32X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeU32X64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeU32X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad16LeS32X64(operands) => Selected {
                operation: u32::from(Opcode::XLoad16LeS32X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeX64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeX64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad64LeX64(operands) => Selected {
                operation: u32::from(Opcode::XLoad64LeX64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XLoad32LeS64X64(operands) => Selected {
                operation: u32::from(Opcode::XLoad32LeS64X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore8X64(operands) => Selected {
                operation: u32::from(Opcode::XStore8X64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore16LeX64(operands) => Selected {
                operation: u32::from(Opcode::XStore16LeX64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore32LeX64(operands) => Selected {
                operation: u32::from(Opcode::XStore32LeX64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XStore64LeX64(operands) => Selected {
                operation: u32::from(Opcode::XStore64LeX64.tag()),
                registers: [
                    operands.value.register.number(),
                    operands.base.register.number(),
                    operands.index.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: i64::from(operands.displacement),
                auxiliary: u32::from(operands.scale),
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xsgt32(operands) => Selected {
                operation: u32::from(Opcode::Xsgt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xsgteq32(operands) => Selected {
                operation: u32::from(Opcode::Xsgteq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xugt32(operands) => Selected {
                operation: u32::from(Opcode::Xugt32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xugteq32(operands) => Selected {
                operation: u32::from(Opcode::Xugteq32.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xsgt64(operands) => Selected {
                operation: u32::from(Opcode::Xsgt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xsgteq64(operands) => Selected {
                operation: u32::from(Opcode::Xsgteq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xugt64(operands) => Selected {
                operation: u32::from(Opcode::Xugt64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xugteq64(operands) => Selected {
                operation: u32::from(Opcode::Xugteq64.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgt32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgteq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugt32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugteq32(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq32.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgt64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgt64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXsgteq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXsgteq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugt64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugt64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::BrIfXugteq64(operands) => Selected {
                operation: u32::from(Opcode::BrIfXugteq64.tag()),
                registers: [
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: Some(operands.target),
                callee: None,
                pc: 0,
            },
            OpCode::MemoryCopy(operands) => Selected {
                operation: u32::from(Opcode::MemoryCopy.tag()),
                registers: [
                    operands.destination.register.number(),
                    operands.source.register.number(),
                    operands.count.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::MemoryMove(operands) => Selected {
                operation: u32::from(Opcode::MemoryMove.tag()),
                registers: [
                    operands.destination.register.number(),
                    operands.source.register.number(),
                    operands.count.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::MemorySet(operands) => Selected {
                operation: u32::from(Opcode::MemorySet.tag()),
                registers: [
                    operands.destination.register.number(),
                    operands.fill.register.number(),
                    operands.count.register.number(),
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::MemoryCompare(operands) => Selected {
                operation: u32::from(Opcode::MemoryCompare.tag()),
                registers: [
                    operands.answer.register.number(),
                    operands.lhs.register.number(),
                    operands.rhs.register.number(),
                    operands.count.register.number(),
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::MemoryCopy8(operands) => Selected {
                operation: u32::from(Opcode::MemoryCopy8.tag()),
                registers: [
                    operands.destination.register.number(),
                    operands.source.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::MemoryCopy64(operands) => Selected {
                operation: u32::from(Opcode::MemoryCopy64.tag()),
                registers: [
                    operands.destination.register.number(),
                    operands.source.register.number(),
                    0,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::DataAddress(operands) => Selected {
                operation: u32::from(Opcode::DataAddress.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.target_index,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::FunctionAddress(operands) => Selected {
                operation: u32::from(Opcode::FunctionAddress.tag()),
                registers: [operands.into.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.target_index,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xlowbits32U6(operands) => Selected {
                operation: u32::from(Opcode::Xlowbits32U6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xlowbits64U6(operands) => Selected {
                operation: u32::from(Opcode::Xlowbits64U6.tag()),
                registers: [
                    operands.into.register.number(),
                    operands.from.register.number(),
                    operands.by,
                    0,
                    0,
                    0,
                ],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::XaddBrIfXneq32I32(operands) => Selected {
                operation: u32::from(Opcode::XaddBrIfXneq32I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: Some(operands.landing),
                callee: None,
                pc: 0,
            },
            OpCode::XaddBrIfXneq64I32(operands) => Selected {
                operation: u32::from(Opcode::XaddBrIfXneq64I32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: Some(operands.landing),
                callee: None,
                pc: 0,
            },
            OpCode::Xacc32U32(operands) => Selected {
                operation: u32::from(Opcode::Xacc32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xacc64U32(operands) => Selected {
                operation: u32::from(Opcode::Xacc64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xand32U32(operands) => Selected {
                operation: u32::from(Opcode::Xand32U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::Xand64U32(operands) => Selected {
                operation: u32::from(Opcode::Xand64U32.tag()),
                registers: [operands.lhs.register.number(), 0, 0, 0, 0, 0],
                immediate: 0,
                auxiliary: operands.rhs,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::EpipeRunHost(operands) => {
                let _ = operands;
                bail!(Unsupported, "eBPF has no ePipe host-run instruction")
            }
            OpCode::RuntimeWorkRead(operands) => {
                let _ = operands;
                bail!(Unsupported, "eBPF has no runtime work-read instruction")
            }
            OpCode::RuntimeWorkAbort(operands) => {
                let _ = operands;
                bail!(Unsupported, "eBPF has no runtime work-abort instruction")
            }
            OpCode::RuntimeWorkWake(operands) => {
                let _ = operands;
                bail!(
                    Unsupported,
                    "eBPF has no targeted runtime work-wake instruction"
                )
            }
            OpCode::RuntimeWorkWakeCurrent(operands) => {
                let _ = operands;
                bail!(
                    Unsupported,
                    "eBPF has no current runtime work-wake instruction"
                )
            }
            OpCode::PacketDataLoad8Abs(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad8Abs.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), 0, 0, 0, 0],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketDataLoad16BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad16BeAbs.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), 0, 0, 0, 0],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketDataLoad32BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad32BeAbs.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), 0, 0, 0, 0],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketDataLoad8Ind(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad8Ind.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), operands.offset.register.number(), 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketDataLoad16BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad16BeInd.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), operands.offset.register.number(), 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketDataLoad32BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketDataLoad32BeInd.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), operands.offset.register.number(), 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketMacLoad8Abs(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad8Abs.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), 0, 0, 0, 0],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketMacLoad16BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad16BeAbs.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), 0, 0, 0, 0],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketMacLoad32BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad32BeAbs.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), 0, 0, 0, 0],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketMacLoad8Ind(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad8Ind.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), operands.offset.register.number(), 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketMacLoad16BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad16BeInd.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), operands.offset.register.number(), 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketMacLoad32BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketMacLoad32BeInd.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), operands.offset.register.number(), 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketNetworkLoad8Abs(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad8Abs.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), 0, 0, 0, 0],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketNetworkLoad16BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad16BeAbs.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), 0, 0, 0, 0],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketNetworkLoad32BeAbs(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad32BeAbs.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), 0, 0, 0, 0],
                immediate: i64::from(operands.displacement),
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketNetworkLoad8Ind(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad8Ind.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), operands.offset.register.number(), 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketNetworkLoad16BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad16BeInd.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), operands.offset.register.number(), 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketNetworkLoad32BeInd(operands) => Selected {
                operation: u32::from(Opcode::PacketNetworkLoad32BeInd.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), operands.offset.register.number(), 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketDataStart(operands) => Selected {
                operation: u32::from(Opcode::PacketDataStart.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
            OpCode::PacketDataEnd(operands) => Selected {
                operation: u32::from(Opcode::PacketDataEnd.tag()),
                registers: [operands.answer.register.number(), operands.context.register.number(), 0, 0, 0, 0],
                immediate: 0,
                auxiliary: 0,
                target: None,
                callee: None,
                pc: 0,
            },
        };
        Ok(1)
    }

    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
        let mut assembler =
            Assembler::new(&self.emission, REGISTERS, Bytes::new(into), 0);
        for (index, emit) in emits.iter().enumerate() {
            let distance = match emit.target {
                Some(target) => {
                    let here = self.selected_slot(SelectionPosition { emits, upto: index })?;
                    let there = self.selected_slot(SelectionPosition { emits, upto: target.to_usize() })?;
                    Some(i16::try_from(i64::from(there) - i64::from(here) - 1)
                        .map_err(|_| error!(InvalidData, "a selected transfer exceeds its displacement"))?)
                }
                None => None,
            };
            match emit.opcode()? {
                Opcode::PacketDataLoad8Abs => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketDataLoad8Abs.tag() as i16,
                        immediate: i32::try_from(emit.immediate).map_err(|_| error!(InvalidData, "packet displacement exceeds i32"))?,
                    })?;
                }
                Opcode::PacketDataLoad16BeAbs => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketDataLoad16BeAbs.tag() as i16,
                        immediate: i32::try_from(emit.immediate).map_err(|_| error!(InvalidData, "packet displacement exceeds i32"))?,
                    })?;
                }
                Opcode::PacketDataLoad32BeAbs => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketDataLoad32BeAbs.tag() as i16,
                        immediate: i32::try_from(emit.immediate).map_err(|_| error!(InvalidData, "packet displacement exceeds i32"))?,
                    })?;
                }
                Opcode::PacketDataLoad8Ind => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketDataLoad8Ind.tag() as i16,
                        immediate: i32::from(BpfRegister::decode(emit.registers[2])?.number()),
                    })?;
                }
                Opcode::PacketDataLoad16BeInd => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketDataLoad16BeInd.tag() as i16,
                        immediate: i32::from(BpfRegister::decode(emit.registers[2])?.number()),
                    })?;
                }
                Opcode::PacketDataLoad32BeInd => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketDataLoad32BeInd.tag() as i16,
                        immediate: i32::from(BpfRegister::decode(emit.registers[2])?.number()),
                    })?;
                }
                Opcode::PacketMacLoad8Abs => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketMacLoad8Abs.tag() as i16,
                        immediate: i32::try_from(emit.immediate).map_err(|_| error!(InvalidData, "packet displacement exceeds i32"))?,
                    })?;
                }
                Opcode::PacketMacLoad16BeAbs => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketMacLoad16BeAbs.tag() as i16,
                        immediate: i32::try_from(emit.immediate).map_err(|_| error!(InvalidData, "packet displacement exceeds i32"))?,
                    })?;
                }
                Opcode::PacketMacLoad32BeAbs => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketMacLoad32BeAbs.tag() as i16,
                        immediate: i32::try_from(emit.immediate).map_err(|_| error!(InvalidData, "packet displacement exceeds i32"))?,
                    })?;
                }
                Opcode::PacketMacLoad8Ind => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketMacLoad8Ind.tag() as i16,
                        immediate: i32::from(BpfRegister::decode(emit.registers[2])?.number()),
                    })?;
                }
                Opcode::PacketMacLoad16BeInd => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketMacLoad16BeInd.tag() as i16,
                        immediate: i32::from(BpfRegister::decode(emit.registers[2])?.number()),
                    })?;
                }
                Opcode::PacketMacLoad32BeInd => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketMacLoad32BeInd.tag() as i16,
                        immediate: i32::from(BpfRegister::decode(emit.registers[2])?.number()),
                    })?;
                }
                Opcode::PacketNetworkLoad8Abs => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketNetworkLoad8Abs.tag() as i16,
                        immediate: i32::try_from(emit.immediate).map_err(|_| error!(InvalidData, "packet displacement exceeds i32"))?,
                    })?;
                }
                Opcode::PacketNetworkLoad16BeAbs => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketNetworkLoad16BeAbs.tag() as i16,
                        immediate: i32::try_from(emit.immediate).map_err(|_| error!(InvalidData, "packet displacement exceeds i32"))?,
                    })?;
                }
                Opcode::PacketNetworkLoad32BeAbs => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketNetworkLoad32BeAbs.tag() as i16,
                        immediate: i32::try_from(emit.immediate).map_err(|_| error!(InvalidData, "packet displacement exceeds i32"))?,
                    })?;
                }
                Opcode::PacketNetworkLoad8Ind => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketNetworkLoad8Ind.tag() as i16,
                        immediate: i32::from(BpfRegister::decode(emit.registers[2])?.number()),
                    })?;
                }
                Opcode::PacketNetworkLoad16BeInd => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketNetworkLoad16BeInd.tag() as i16,
                        immediate: i32::from(BpfRegister::decode(emit.registers[2])?.number()),
                    })?;
                }
                Opcode::PacketNetworkLoad32BeInd => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketNetworkLoad32BeInd.tag() as i16,
                        immediate: i32::from(BpfRegister::decode(emit.registers[2])?.number()),
                    })?;
                }
                Opcode::PacketDataStart => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketDataStart.tag() as i16,
                        immediate: 0,
                    })?;
                }
                Opcode::PacketDataEnd => {
                    assembler.put(Insn {
                        opcode: NATIVE_PACKET,
                        registers: RegisterPair { destination: BpfRegister::decode(emit.registers[0])?, source: BpfRegister::decode(emit.registers[1])? }.byte(),
                        offset: Opcode::PacketDataEnd.tag() as i16,
                        immediate: 0,
                    })?;
                }
                _ => assembler.lower(emit, distance)?,
            }
        }
        Ok(assembler
            .written()
            .to_usize()
            .saturating_mul(INSTRUCTION_BYTES))
    }

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Nop {} = *operands;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ret {} = *operands;
        self.encode(Insn {
            opcode: JMP | OP_EXIT,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Call { record } = *operands;
        let at = self.encode(Insn {
            opcode: JMP | OP_CALL,
            registers: CallRegisterPair {
                destination: BpfRegister::R0,
                source: CallSource::LocalRecord,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.relocate(PendingCall {
            instruction: at,
            target_record: record,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Call1 { argument0, record } = *operands;
        let spill_end = self.frame_bytes.checked_add(8)
            .filter(|bytes| *bytes <= self.options.frame_bytes)
            .ok_or_else(|| error!(OutOfMemory, "call arguments exceed the available frame"))?;
        self.frame_peak = self.frame_peak.max(spill_end);
        let argument0_slot = Self::displacement(-i64::from(self.frame_bytes) - 8)?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::FramePointer, source: self.guest(argument0.register)? }.byte(),
            offset: argument0_slot,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::R0, source: BpfRegister::FramePointer }.byte(),
            offset: argument0_slot,
            immediate: 0,
        })?;
        let at = self.encode(Insn {
            opcode: JMP | OP_CALL,
            registers: CallRegisterPair { destination: BpfRegister::R0, source: CallSource::LocalRecord }.byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.relocate(PendingCall { instruction: at, target_record: record })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Call2 { argument0, argument1, record } = *operands;
        let spill_end = self.frame_bytes.checked_add(16)
            .filter(|bytes| *bytes <= self.options.frame_bytes)
            .ok_or_else(|| error!(OutOfMemory, "call arguments exceed the available frame"))?;
        self.frame_peak = self.frame_peak.max(spill_end);
        let argument0_slot = Self::displacement(-i64::from(self.frame_bytes) - 8)?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::FramePointer, source: self.guest(argument0.register)? }.byte(),
            offset: argument0_slot,
            immediate: 0,
        })?;
        let argument1_slot = Self::displacement(-i64::from(self.frame_bytes) - 16)?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::FramePointer, source: self.guest(argument1.register)? }.byte(),
            offset: argument1_slot,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::R0, source: BpfRegister::FramePointer }.byte(),
            offset: argument0_slot,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::R1, source: BpfRegister::FramePointer }.byte(),
            offset: argument1_slot,
            immediate: 0,
        })?;
        let at = self.encode(Insn {
            opcode: JMP | OP_CALL,
            registers: CallRegisterPair { destination: BpfRegister::R0, source: CallSource::LocalRecord }.byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.relocate(PendingCall { instruction: at, target_record: record })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Call3 { argument0, argument1, argument2, record } = *operands;
        let spill_end = self.frame_bytes.checked_add(24)
            .filter(|bytes| *bytes <= self.options.frame_bytes)
            .ok_or_else(|| error!(OutOfMemory, "call arguments exceed the available frame"))?;
        self.frame_peak = self.frame_peak.max(spill_end);
        let argument0_slot = Self::displacement(-i64::from(self.frame_bytes) - 8)?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::FramePointer, source: self.guest(argument0.register)? }.byte(),
            offset: argument0_slot,
            immediate: 0,
        })?;
        let argument1_slot = Self::displacement(-i64::from(self.frame_bytes) - 16)?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::FramePointer, source: self.guest(argument1.register)? }.byte(),
            offset: argument1_slot,
            immediate: 0,
        })?;
        let argument2_slot = Self::displacement(-i64::from(self.frame_bytes) - 24)?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::FramePointer, source: self.guest(argument2.register)? }.byte(),
            offset: argument2_slot,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::R0, source: BpfRegister::FramePointer }.byte(),
            offset: argument0_slot,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::R1, source: BpfRegister::FramePointer }.byte(),
            offset: argument1_slot,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::R2, source: BpfRegister::FramePointer }.byte(),
            offset: argument2_slot,
            immediate: 0,
        })?;
        let at = self.encode(Insn {
            opcode: JMP | OP_CALL,
            registers: CallRegisterPair { destination: BpfRegister::R0, source: CallSource::LocalRecord }.byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.relocate(PendingCall { instruction: at, target_record: record })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Call4 { argument0, argument1, argument2, argument3, record } = *operands;
        let spill_end = self.frame_bytes.checked_add(32)
            .filter(|bytes| *bytes <= self.options.frame_bytes)
            .ok_or_else(|| error!(OutOfMemory, "call arguments exceed the available frame"))?;
        self.frame_peak = self.frame_peak.max(spill_end);
        let argument0_slot = Self::displacement(-i64::from(self.frame_bytes) - 8)?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::FramePointer, source: self.guest(argument0.register)? }.byte(),
            offset: argument0_slot,
            immediate: 0,
        })?;
        let argument1_slot = Self::displacement(-i64::from(self.frame_bytes) - 16)?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::FramePointer, source: self.guest(argument1.register)? }.byte(),
            offset: argument1_slot,
            immediate: 0,
        })?;
        let argument2_slot = Self::displacement(-i64::from(self.frame_bytes) - 24)?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::FramePointer, source: self.guest(argument2.register)? }.byte(),
            offset: argument2_slot,
            immediate: 0,
        })?;
        let argument3_slot = Self::displacement(-i64::from(self.frame_bytes) - 32)?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::FramePointer, source: self.guest(argument3.register)? }.byte(),
            offset: argument3_slot,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::R0, source: BpfRegister::FramePointer }.byte(),
            offset: argument0_slot,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::R1, source: BpfRegister::FramePointer }.byte(),
            offset: argument1_slot,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::R2, source: BpfRegister::FramePointer }.byte(),
            offset: argument2_slot,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_DW,
            registers: RegisterPair { destination: BpfRegister::R3, source: BpfRegister::FramePointer }.byte(),
            offset: argument3_slot,
            immediate: 0,
        })?;
        let at = self.encode(Insn {
            opcode: JMP | OP_CALL,
            registers: CallRegisterPair { destination: BpfRegister::R0, source: CallSource::LocalRecord }.byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.relocate(PendingCall { instruction: at, target_record: record })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::CallIndirect { target: _ } = *operands;
        bail!(
            Unsupported,
            "eBPF has no returning indirect-call instruction"
        )
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Jump { target } = *operands;
        let at = self.encode(Insn {
            opcode: JMP | OP_JA,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIf { condition, target } = *operands;
        let condition = self.guest(condition.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JNE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: condition,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfNot { condition, target } =
            *operands;
        let condition = self.guest(condition.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JEQ | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: condition,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXeq32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JEQ | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXneq32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JNE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslt32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSLT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslteq32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSLE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXult32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JLT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXulteq32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JLE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXeq64 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JEQ | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXneq64 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JNE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslt64 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JSLT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslteq64 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JSLE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXult64 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JLT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXulteq64 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JLE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXeq32I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JEQ | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXeq32I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JEQ | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXneq32I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JNE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXneq32I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JNE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslt32I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSLT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslt32I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSLT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgt32I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSGT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgt32I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSGT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslteq32I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSLE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslteq32I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSLE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgteq32I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSGE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgteq32I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSGE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXult32U8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(rhs);
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JLT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXult32U32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JLT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXulteq32U8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(rhs);
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JLE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXulteq32U32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JLE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugt32U8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(rhs);
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JGT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugt32U32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JGT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugteq32U8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(rhs);
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JGE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugteq32U32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JGE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXeq64I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP | OP_JEQ | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXeq64I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP | OP_JEQ | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXneq64I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP | OP_JNE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXneq64I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP | OP_JNE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslt64I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP | OP_JSLT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslt64I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP | OP_JSLT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgt64I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP | OP_JSGT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgt64I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP | OP_JSGT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslteq64I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP | OP_JSLE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXslteq64I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP | OP_JSLE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgteq64I8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(i8::from_ne_bytes([rhs]));
        let at = self.encode(Insn {
            opcode: JMP | OP_JSGE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgteq64I32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from_ne_bytes(rhs.to_ne_bytes());
        let at = self.encode(Insn {
            opcode: JMP | OP_JSGE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXult64U8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(rhs);
        let at = self.encode(Insn {
            opcode: JMP | OP_JLT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXult64U32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let comparison = self.scratch(ScratchRegister::First)?;
        let halves = ImmediateHalves::from_value(u64::from(rhs));
        self.encode(Insn {
            opcode: LD | MODE_IMM | SIZE_DW,
            registers: RegisterPair {
                destination: comparison,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.low,
        })?;
        self.encode(Insn {
            opcode: 0,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.high,
        })?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JLT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: comparison,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXulteq64U8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(rhs);
        let at = self.encode(Insn {
            opcode: JMP | OP_JLE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXulteq64U32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let comparison = self.scratch(ScratchRegister::First)?;
        let halves = ImmediateHalves::from_value(u64::from(rhs));
        self.encode(Insn {
            opcode: LD | MODE_IMM | SIZE_DW,
            registers: RegisterPair {
                destination: comparison,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.low,
        })?;
        self.encode(Insn {
            opcode: 0,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.high,
        })?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JLE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: comparison,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugt64U8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(rhs);
        let at = self.encode(Insn {
            opcode: JMP | OP_JGT | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugt64U32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let comparison = self.scratch(ScratchRegister::First)?;
        let halves = ImmediateHalves::from_value(u64::from(rhs));
        self.encode(Insn {
            opcode: LD | MODE_IMM | SIZE_DW,
            registers: RegisterPair {
                destination: comparison,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.low,
        })?;
        self.encode(Insn {
            opcode: 0,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.high,
        })?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JGT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: comparison,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugteq64U8 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let immediate = i32::from(rhs);
        let at = self.encode(Insn {
            opcode: JMP | OP_JGE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: lhs,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: immediate,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugteq64U32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let comparison = self.scratch(ScratchRegister::First)?;
        let halves = ImmediateHalves::from_value(u64::from(rhs));
        self.encode(Insn {
            opcode: LD | MODE_IMM | SIZE_DW,
            registers: RegisterPair {
                destination: comparison,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.low,
        })?;
        self.encode(Insn {
            opcode: 0,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.high,
        })?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JGE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: comparison,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrTable32 { index: _, arms: _ } =
            *operands;
        bail!(Unsupported, "eBPF has no instruction for `BrTable32`")
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmov { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xzero { into } = *operands;
        let into = self.guest(into.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xone { into } = *operands;
        let into = self.guest(into.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst8 { into, immediate } = *operands;
        let into = self.guest(into.register)?;
        let value = i64::from(immediate).to_unsigned();
        let halves = ImmediateHalves::from_value(value);
        self.encode(Insn {
            opcode: LD | MODE_IMM | SIZE_DW,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.low,
        })?;
        self.encode(Insn {
            opcode: 0,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.high,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst16 { into, immediate } =
            *operands;
        let into = self.guest(into.register)?;
        let value = i64::from(immediate).to_unsigned();
        let halves = ImmediateHalves::from_value(value);
        self.encode(Insn {
            opcode: LD | MODE_IMM | SIZE_DW,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.low,
        })?;
        self.encode(Insn {
            opcode: 0,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.high,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst32 { into, immediate } =
            *operands;
        let into = self.guest(into.register)?;
        let value = i64::from(immediate).to_unsigned();
        let halves = ImmediateHalves::from_value(value);
        self.encode(Insn {
            opcode: LD | MODE_IMM | SIZE_DW,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.low,
        })?;
        self.encode(Insn {
            opcode: 0,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.high,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xconst64 { into, immediate } =
            *operands;
        let into = self.guest(into.register)?;
        let value = i64::from(immediate).to_unsigned();
        let halves = ImmediateHalves::from_value(value);
        self.encode(Insn {
            opcode: LD | MODE_IMM | SIZE_DW,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.low,
        })?;
        self.encode(Insn {
            opcode: 0,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.high,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd32U8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_ADD | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd32U32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from_ne_bytes(immediate.to_ne_bytes());
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_ADD | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd64U8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd64U32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let right = self.scratch(ScratchRegister::First)?;
        let halves = ImmediateHalves::from_value(u64::from(immediate));
        self.encode(Insn {
            opcode: LD | MODE_IMM | SIZE_DW,
            registers: RegisterPair {
                destination: right,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.low,
        })?;
        self.encode(Insn {
            opcode: 0,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.high,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: right,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmadd32 {
            into,
            lhs,
            rhs,
            addend,
        } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let addend = self.guest(addend.register)?;
        let product = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: product,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: product,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: addend,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: product,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmadd64 {
            into,
            lhs,
            rhs,
            addend,
        } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let addend = self.guest(addend.register)?;
        let product = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: product,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: product,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: addend,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: product,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_SUB | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub32U8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_SUB | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub32U32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from_ne_bytes(immediate.to_ne_bytes());
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_SUB | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_SUB | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub64U8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_SUB | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub64U32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let right = self.scratch(ScratchRegister::First)?;
        let halves = ImmediateHalves::from_value(u64::from(immediate));
        self.encode(Insn {
            opcode: LD | MODE_IMM | SIZE_DW,
            registers: RegisterPair {
                destination: right,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.low,
        })?;
        self.encode(Insn {
            opcode: 0,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: halves.high,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_SUB | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: right,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XMul32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul32S8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_MUL | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul32S32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from_ne_bytes(immediate.to_ne_bytes());
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_MUL | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XMul64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul64S8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmul64S32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from_ne_bytes(immediate.to_ne_bytes());
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xctz32 { into: _, from: _ } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xctz32` encoding")
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xctz64 { into: _, from: _ } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xctz64` encoding")
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xclz32 { into: _, from: _ } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xclz32` encoding")
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xclz64 { into: _, from: _ } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xclz64` encoding")
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xpopcnt32 { into: _, from: _ } =
            *operands;
        bail!(Unsupported, "userspace BPF has no `Xpopcnt32` encoding")
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xpopcnt64 { into: _, from: _ } =
            *operands;
        bail!(Unsupported, "userspace BPF has no `Xpopcnt64` encoding")
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xrotl32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xrotl32` encoding")
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xrotl64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xrotl64` encoding")
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xrotr32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xrotr32` encoding")
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xrotr64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xrotr64` encoding")
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshl32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_LSH | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshr32S { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_ARSH | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshr32U { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_RSH | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshl64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshr64S { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ARSH | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshr64U { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshl32U6 { into, from, by } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(by);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshr32SU6 { into, from, by } =
            *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(by);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_ARSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshr32UU6 { into, from, by } =
            *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(by);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshl64U6 { into, from, by } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(by);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshr64SU6 { into, from, by } =
            *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(by);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ARSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xshr64UU6 { into, from, by } =
            *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(by);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xneg32 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_NEG | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xneg64 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_NEG | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xeq64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP | OP_JEQ | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xneq64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP | OP_JNE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xslt64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP | OP_JSLT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xslteq64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP | OP_JSLE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xult64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP | OP_JLT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xulteq64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP | OP_JLE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xeq32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP32 | OP_JEQ | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xneq32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP32 | OP_JNE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xslt32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP32 | OP_JSLT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xslteq32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP32 | OP_JSLE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xult32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP32 | OP_JLT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xulteq32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 1,
        })?;
        self.encode(Insn {
            opcode: JMP32 | OP_JLE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: result,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32O32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8U32O32` encoding")
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32O32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8S32O32` encoding")
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32O32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeU32O32` encoding"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32O32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeS32O32` encoding"
        )
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad32LeO32` encoding")
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad64LeO32` encoding")
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore8O32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore8O32` encoding")
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore16LeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore16LeO32` encoding")
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore32LeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore32LeO32` encoding")
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore64LeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore64LeO32` encoding")
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32Z {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8U32Z` encoding")
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32Z {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8S32Z` encoding")
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32Z {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad16LeU32Z` encoding")
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32Z {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad16LeS32Z` encoding")
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad32LeZ` encoding")
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad64LeZ` encoding")
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore8Z {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore8Z` encoding")
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore16LeZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore16LeZ` encoding")
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore32LeZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore32LeZ` encoding")
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore64LeZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore64LeZ` encoding")
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32G32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8U32G32` encoding")
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32G32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8S32G32` encoding")
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32G32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeU32G32` encoding"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32G32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeS32G32` encoding"
        )
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeG32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad32LeG32` encoding")
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeG32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad64LeG32` encoding")
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore8G32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore8G32` encoding")
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore16LeG32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore16LeG32` encoding")
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore32LeG32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore32LeG32` encoding")
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore64LeG32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore64LeG32` encoding")
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32G32Bne {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad8U32G32Bne` encoding"
        )
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32G32Bne {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad8S32G32Bne` encoding"
        )
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32G32Bne {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeU32G32Bne` encoding"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32G32Bne {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeS32G32Bne` encoding"
        )
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeG32Bne {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad32LeG32Bne` encoding"
        )
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeG32Bne {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad64LeG32Bne` encoding"
        )
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore8G32Bne {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore8G32Bne` encoding")
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore16LeG32Bne {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XStore16LeG32Bne` encoding"
        )
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore32LeG32Bne {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XStore32LeG32Bne` encoding"
        )
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore64LeG32Bne {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XStore64LeG32Bne` encoding"
        )
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PushFrame {} = *operands;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PopFrame {} = *operands;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PushFrameSave {
            extent,
            preserved: _,
        } = *operands;
        let bytes = extent.map(::core::num::NonZeroU32::get).unwrap_or(0);
        let held = self.frame_bytes.checked_add(bytes).ok_or_else(|| {
            error!(InvalidInput, "a frame reservation outran its own counter")
        })?;
        self.frame_bytes = held;
        self.frame_peak = self.frame_peak.max(held);
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PopFrameRestore {
            extent,
            preserved: _,
        } = *operands;
        let bytes = extent.map(::core::num::NonZeroU32::get).unwrap_or(0);
        self.frame_bytes =
            self.frame_bytes.checked_sub(bytes).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a frame closed by {bytes} bytes, more than it had open"
                )
            })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::StackAlloc32 { word: bytes } =
            *operands;
        let held = self.frame_bytes.checked_add(bytes).ok_or_else(|| {
            error!(InvalidInput, "a frame reservation outran its own counter")
        })?;
        self.frame_bytes = held;
        self.frame_peak = self.frame_peak.max(held);
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::StackFree32 { word: bytes } = *operands;
        self.frame_bytes =
            self.frame_bytes.checked_sub(bytes).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a frame closed by {bytes} bytes, more than it had open"
                )
            })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Zext8 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_AND | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 255,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Zext16 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_AND | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 65535,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Zext32 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU32 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Sext8 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 8,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ARSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 8,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Sext16 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 16,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ARSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 16,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Sext32 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 32,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ARSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 32,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XAbs32 { into: _, from: _ } = *operands;
        bail!(Unsupported, "userspace BPF has no `XAbs32` encoding")
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XAbs64 { into: _, from: _ } = *operands;
        bail!(Unsupported, "userspace BPF has no `XAbs64` encoding")
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XDiv32S { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;

        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_DIV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: SIGNED,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XDiv64S { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;

        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_DIV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: SIGNED,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XDiv32U { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_DIV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XDiv64U { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_DIV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XRem32S { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;

        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_MOD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: SIGNED,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XRem64S { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;

        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: SIGNED,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XRem32U { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_MOD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XRem64U { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBand32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_AND | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband32S8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_AND | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband32S32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from_ne_bytes(immediate.to_ne_bytes());
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_AND | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBand64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_AND | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband64S8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_AND | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xband64S32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from_ne_bytes(immediate.to_ne_bytes());
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_AND | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBor32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_OR | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor32S8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_OR | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor32S32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from_ne_bytes(immediate.to_ne_bytes());
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_OR | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBor64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_OR | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor64S8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_OR | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbor64S32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from_ne_bytes(immediate.to_ne_bytes());
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_OR | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBxor32 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_XOR | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor32S8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_XOR | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor32S32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from_ne_bytes(immediate.to_ne_bytes());
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_XOR | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBxor64 { into, lhs, rhs } = *operands;
        let into = self.guest(into.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let result = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_XOR | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: result,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: result,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor64S8 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from(immediate);
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_XOR | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbxor64S32 {
            into,
            from,
            immediate,
        } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        let immediate = i32::from_ne_bytes(immediate.to_ne_bytes());
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_XOR | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBnot32 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU32 | OP_XOR | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: -1,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XBnot64 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_XOR | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: -1,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmin32U {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xmin32U` encoding")
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmin32S {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xmin32S` encoding")
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmax32U {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xmax32U` encoding")
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmax32S {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xmax32S` encoding")
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmin64U {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xmin64U` encoding")
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmin64S {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xmin64S` encoding")
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmax64U {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xmax64U` encoding")
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xmax64S {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xmax64S` encoding")
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XSelect32 {
            into,
            condition,
            if_true: when_true,
            if_false: when_false,
        } = *operands;
        let into = self.guest(into.register)?;
        let condition = self.guest(condition.register)?;
        let when_true = self.guest(when_true.register)?;
        let when_false = self.guest(when_false.register)?;
        let selected = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: selected,
                source: when_true,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: JMP32 | OP_JNE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: condition,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: selected,
                source: when_false,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: selected,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XSelect64 {
            into,
            condition,
            if_true: when_true,
            if_false: when_false,
        } = *operands;
        let into = self.guest(into.register)?;
        let condition = self.guest(condition.register)?;
        let when_true = self.guest(when_true.register)?;
        let when_false = self.guest(when_false.register)?;
        let selected = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: selected,
                source: when_true,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: JMP | OP_JNE | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: condition,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: selected,
                source: when_false,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: selected,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Trap { site: _ } = *operands;
        let immediate = i32::try_from(REFUSED_STATUS).map_err(|_| {
            error!(InvalidInput, "the refusal status exceeds an eBPF word")
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.encode(Insn {
            opcode: JMP | OP_EXIT,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::CallIndirectHost { syscall } =
            *operands;
        let immediate = i32::try_from(syscall).map_err(|_| {
            error!(InvalidInput, "the host-call ordinal exceeds an eBPF word")
        })?;
        self.encode(Insn {
            opcode: JMP | OP_CALL,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: immediate,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xpcadd {
            into: _,
            address: _,
        } = *operands;
        bail!(Unsupported, "eBPF has no instruction for `Xpcadd`")
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XmovFp { into } = *operands;
        let into = self.guest(into.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::FramePointer,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XmovLr { into: _ } = *operands;
        bail!(Unsupported, "userspace BPF has no `XmovLr` encoding")
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Bswap32 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_END | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 32,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Bswap64 { into, from } = *operands;
        let into = self.guest(into.register)?;
        let from = self.guest(from.register)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: from,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_END | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: into,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 64,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd32UoverflowTrap {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `Xadd32UoverflowTrap` encoding"
        )
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd64UoverflowTrap {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `Xadd64UoverflowTrap` encoding"
        )
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XMulHi64S {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XMulHi64S` encoding")
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XMulHi64U {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XMulHi64U` encoding")
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbmask32 { into: _, from: _ } =
            *operands;
        bail!(Unsupported, "userspace BPF has no `Xbmask32` encoding")
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xbmask64 { into: _, from: _ } =
            *operands;
        bail!(Unsupported, "userspace BPF has no `Xbmask64` encoding")
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16BeU32O32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16BeU32O32` encoding"
        )
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16BeS32O32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16BeS32O32` encoding"
        )
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32BeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad32BeO32` encoding")
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64BeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad64BeO32` encoding")
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore16BeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore16BeO32` encoding")
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore32BeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore32BeO32` encoding")
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore64BeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore64BeO32` encoding")
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32BeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload32BeO32`"
        )
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64BeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload64BeO32`"
        )
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fstore32BeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore32BeO32`"
        )
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fstore64BeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore64BeO32`"
        )
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32LeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload32LeO32`"
        )
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64LeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload64LeO32`"
        )
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fstore32LeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore32LeO32`"
        )
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fstore64LeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore64LeO32`"
        )
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32LeZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload32LeZ`"
        )
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64LeZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload64LeZ`"
        )
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fstore32LeZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore32LeZ`"
        )
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fstore64LeZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore64LeZ`"
        )
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload32LeG32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload32LeG32`"
        )
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fload64LeG32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fload64LeG32`"
        )
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fstore32LeG32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore32LeG32`"
        )
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fstore64LeG32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fstore64LeG32`"
        )
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad128O32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad128O32`"
        )
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Vstore128LeO32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Vstore128LeO32`"
        )
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad128Z {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad128Z`"
        )
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Vstore128LeZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Vstore128LeZ`"
        )
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad128G32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad128G32`"
        )
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Vstore128LeG32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Vstore128LeG32`"
        )
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fmov { into: _, from: _ } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fmov`"
        )
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Vmov { into: _, from: _ } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Vmov`"
        )
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastIntFromFloat32 {
            into: _,
            from: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `BitcastIntFromFloat32`"
        )
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastIntFromFloat64 {
            into: _,
            from: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `BitcastIntFromFloat64`"
        )
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastFloatFromInt32 {
            into: _,
            from: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `BitcastFloatFromInt32`"
        )
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::BitcastFloatFromInt64 {
            into: _,
            from: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `BitcastFloatFromInt64`"
        )
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FConst32 { into: _, value: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FConst32`"
        )
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FConst64 {
            into: _,
            immediate: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FConst64`"
        )
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Feq32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Feq32`"
        )
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneq32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fneq32`"
        )
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flt32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Flt32`"
        )
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flteq32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Flteq32`"
        )
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Feq64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Feq64`"
        )
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneq64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fneq64`"
        )
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flt64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Flt64`"
        )
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Flteq64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Flteq64`"
        )
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FSelect32 {
            into: _,
            condition: _,
            if_true: _,
            if_false: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FSelect32`"
        )
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FSelect64 {
            into: _,
            condition: _,
            if_true: _,
            if_false: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FSelect64`"
        )
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromF64 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F32FromF64`"
        )
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromF32 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F64FromF32`"
        )
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX32S { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F32FromX32S`"
        )
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX32U { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F32FromX32U`"
        )
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX64S { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F32FromX64S`"
        )
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F32FromX64U { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F32FromX64U`"
        )
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX32S { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F64FromX32S`"
        )
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX32U { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F64FromX32U`"
        )
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX64S { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F64FromX64S`"
        )
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::F64FromX64U { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `F64FromX64U`"
        )
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32S { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF32S`"
        )
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32U { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF32U`"
        )
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64S { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF64S`"
        )
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64U { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF64U`"
        )
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32S { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF32S`"
        )
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32U { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF32U`"
        )
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64S { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF64S`"
        )
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64U { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF64U`"
        )
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32SSat { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF32SSat`"
        )
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF32USat { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF32USat`"
        )
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64SSat { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF64SSat`"
        )
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X32FromF64USat { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X32FromF64USat`"
        )
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32SSat { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF32SSat`"
        )
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF32USat { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF32USat`"
        )
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64SSat { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF64SSat`"
        )
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::X64FromF64USat { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `X64FromF64USat`"
        )
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FCopySign32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FCopySign32`"
        )
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FCopySign64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FCopySign64`"
        )
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fadd32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fadd32`"
        )
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fsub32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fsub32`"
        )
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fmul32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fmul32`"
        )
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fdiv32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fdiv32`"
        )
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fmaximum32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fmaximum32`"
        )
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fminimum32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fminimum32`"
        )
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ftrunc32 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Ftrunc32`"
        )
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ffloor32 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Ffloor32`"
        )
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fceil32 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fceil32`"
        )
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fnearest32 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fnearest32`"
        )
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fsqrt32 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fsqrt32`"
        )
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneg32 { into: _, from: _ } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fneg32`"
        )
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fabs32 { into: _, from: _ } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fabs32`"
        )
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fadd64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fadd64`"
        )
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fsub64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fsub64`"
        )
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fmul64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fmul64`"
        )
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fdiv64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fdiv64`"
        )
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fmaximum64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fmaximum64`"
        )
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fminimum64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fminimum64`"
        )
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ftrunc64 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Ftrunc64`"
        )
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Ffloor64 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Ffloor64`"
        )
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fceil64 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fceil64`"
        )
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fnearest64 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fnearest64`"
        )
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fsqrt64 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fsqrt64`"
        )
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fneg64 { into: _, from: _ } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fneg64`"
        )
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Fabs64 { into: _, from: _ } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Fabs64`"
        )
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Vconst128 { into: _, value: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `Vconst128`"
        )
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad8x8SZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad8x8SZ`"
        )
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad8x8UZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad8x8UZ`"
        )
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad16x4LeSZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad16x4LeSZ`"
        )
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad16x4LeUZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad16x4LeUZ`"
        )
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad32x2LeSZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad32x2LeSZ`"
        )
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VLoad32x2LeUZ {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VLoad32x2LeUZ`"
        )
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV8x16 {
            into: _,
            from: _,
            immediate: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `XExtractV8x16`"
        )
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV16x8 {
            into: _,
            from: _,
            immediate: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `XExtractV16x8`"
        )
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV32x4 {
            into: _,
            from: _,
            immediate: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `XExtractV32x4`"
        )
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XExtractV64x2 {
            into: _,
            from: _,
            immediate: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `XExtractV64x2`"
        )
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FExtractV32x4 {
            into: _,
            from: _,
            immediate: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FExtractV32x4`"
        )
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FExtractV64x2 {
            into: _,
            from: _,
            immediate: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `FExtractV64x2`"
        )
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX8 {
            into: _,
            from: _,
            lane_source: _,
            lane: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertX8`"
        )
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX16 {
            into: _,
            from: _,
            lane_source: _,
            lane: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertX16`"
        )
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX32 {
            into: _,
            from: _,
            lane_source: _,
            lane: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertX32`"
        )
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertX64 {
            into: _,
            from: _,
            lane_source: _,
            lane: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertX64`"
        )
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertF32 {
            into: _,
            from: _,
            lane_source: _,
            lane: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertF32`"
        )
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VInsertF64 {
            into: _,
            from: _,
            lane_source: _,
            lane: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VInsertF64`"
        )
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VShuffle {
            into: _,
            lhs: _,
            rhs: _,
            mask: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VShuffle`"
        )
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xadd128 {
            into_low: low,
            into_high: high,
            lhs_low,
            lhs_high,
            rhs_low,
            rhs_high,
        } = *operands;
        let low = self.guest(low.register)?;
        let high = self.guest(high.register)?;
        let lhs_low = self.guest(lhs_low.register)?;
        let lhs_high = self.guest(lhs_high.register)?;
        let rhs_low = self.guest(rhs_low.register)?;
        let rhs_high = self.guest(rhs_high.register)?;

        let staged_low = self.scratch(ScratchRegister::First)?;
        let staged_high = self.scratch(ScratchRegister::Second)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: staged_low,
                source: lhs_low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: staged_high,
                source: lhs_high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: staged_high,
                source: rhs_high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: staged_low,
                source: rhs_low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: JMP | OP_JGE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: staged_low,
                source: rhs_low,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: staged_high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: CARRY,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: staged_high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: staged_low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsub128 {
            into_low: low,
            into_high: high,
            lhs_low,
            lhs_high,
            rhs_low,
            rhs_high,
        } = *operands;
        let low = self.guest(low.register)?;
        let high = self.guest(high.register)?;
        let lhs_low = self.guest(lhs_low.register)?;
        let lhs_high = self.guest(lhs_high.register)?;
        let rhs_low = self.guest(rhs_low.register)?;
        let rhs_high = self.guest(rhs_high.register)?;

        let staged_low = self.scratch(ScratchRegister::First)?;
        let staged_high = self.scratch(ScratchRegister::Second)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: staged_low,
                source: lhs_low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: staged_high,
                source: lhs_high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_SUB | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: staged_high,
                source: rhs_high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: JMP | OP_JGE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: staged_low,
                source: rhs_low,
            }
            .byte(),
            offset: SKIPS_ONE,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_SUB | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: staged_high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: CARRY,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_SUB | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: staged_low,
                source: rhs_low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: staged_high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: staged_low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xwidemul64S {
            into_low: low,
            into_high: high,
            lhs,
            rhs,
        } = *operands;
        let low = self.guest(low.register)?;
        let high = self.guest(high.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;

        let held_lhs = self.scratch(ScratchRegister::First)?;
        let held_rhs = self.scratch(ScratchRegister::Second)?;
        let middle = self.scratch(ScratchRegister::Third)?;
        let upper = self.scratch(ScratchRegister::Fourth)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: held_lhs,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: held_rhs,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: middle,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: middle,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: upper,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: middle,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: upper,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: middle,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: upper,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: upper,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: middle,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: upper,
                source: middle,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ARSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: SIGN_SHIFT,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_AND | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_SUB | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: upper,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ARSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: SIGN_SHIFT,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_AND | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_SUB | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: upper,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: upper,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xwidemul64U {
            into_low: low,
            into_high: high,
            lhs,
            rhs,
        } = *operands;
        let low = self.guest(low.register)?;
        let high = self.guest(high.register)?;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;

        let held_lhs = self.scratch(ScratchRegister::First)?;
        let held_rhs = self.scratch(ScratchRegister::Second)?;
        let middle = self.scratch(ScratchRegister::Third)?;
        let upper = self.scratch(ScratchRegister::Fourth)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: held_lhs,
                source: lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: held_rhs,
                source: rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: middle,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: middle,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: upper,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: middle,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: upper,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: middle,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: upper,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: low,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: high,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: high,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: upper,
                source: low,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_RSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: middle,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: HALF_WORD_BITS,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ADD | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: upper,
                source: middle,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_lhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MUL | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: low,
                source: held_rhs,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: high,
                source: upper,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI8 {
            into: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `AtomicLoadI8` encoding")
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI16Little {
            into: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicLoadI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI16Big {
            into: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicLoadI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI32Little {
            into: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicLoadI32Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI32Big {
            into: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicLoadI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI64Little {
            into: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicLoadI64Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicLoadI64Big {
            into: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicLoadI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI8 {
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `AtomicStoreI8` encoding")
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI16Little {
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicStoreI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI16Big {
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicStoreI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI32Little {
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicStoreI32Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI32Big {
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicStoreI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI64Little {
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicStoreI64Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicStoreI64Big {
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicStoreI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicCompareAndSwapI8` encoding"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicCompareAndSwapI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicCompareAndSwapI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI32Little {
            into: _,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_W,
            registers: RegisterPair {
                destination: base,
                source: operand,
            }
            .byte(),
            offset: displacement,
            immediate: ATOMIC_CMPXCHG,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicCompareAndSwapI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI64Little {
            into: _,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_DW,
            registers: RegisterPair {
                destination: base,
                source: operand,
            }
            .byte(),
            offset: displacement,
            immediate: ATOMIC_CMPXCHG,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicCompareAndSwapI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicCompareAndSwapI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `AtomicAddI8` encoding")
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicAddI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicAddI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        let into = self.guest(into.register)?;
        let exchange = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: exchange,
                source: operand,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_W,
            registers: RegisterPair {
                destination: base,
                source: exchange,
            }
            .byte(),
            offset: displacement,
            immediate: i32::from(OP_ADD) | ATOMIC_FETCH,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: exchange,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicAddI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        let into = self.guest(into.register)?;
        let exchange = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: exchange,
                source: operand,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_DW,
            registers: RegisterPair {
                destination: base,
                source: exchange,
            }
            .byte(),
            offset: displacement,
            immediate: i32::from(OP_ADD) | ATOMIC_FETCH,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: exchange,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAddI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicAddI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `AtomicSubI8` encoding")
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSubI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSubI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI32Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSubI32Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSubI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI64Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSubI64Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSubI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSubI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `AtomicAndI8` encoding")
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicAndI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicAndI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        let into = self.guest(into.register)?;
        let exchange = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: exchange,
                source: operand,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_W,
            registers: RegisterPair {
                destination: base,
                source: exchange,
            }
            .byte(),
            offset: displacement,
            immediate: i32::from(OP_AND) | ATOMIC_FETCH,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: exchange,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicAndI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        let into = self.guest(into.register)?;
        let exchange = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: exchange,
                source: operand,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_DW,
            registers: RegisterPair {
                destination: base,
                source: exchange,
            }
            .byte(),
            offset: displacement,
            immediate: i32::from(OP_AND) | ATOMIC_FETCH,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: exchange,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicAndI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicAndI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `AtomicNandI8` encoding")
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicNandI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicNandI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI32Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicNandI32Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicNandI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI64Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicNandI64Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicNandI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicNandI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `AtomicOrI8` encoding")
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicOrI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicOrI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        let into = self.guest(into.register)?;
        let exchange = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: exchange,
                source: operand,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_W,
            registers: RegisterPair {
                destination: base,
                source: exchange,
            }
            .byte(),
            offset: displacement,
            immediate: i32::from(OP_OR) | ATOMIC_FETCH,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: exchange,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicOrI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        let into = self.guest(into.register)?;
        let exchange = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: exchange,
                source: operand,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_DW,
            registers: RegisterPair {
                destination: base,
                source: exchange,
            }
            .byte(),
            offset: displacement,
            immediate: i32::from(OP_OR) | ATOMIC_FETCH,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: exchange,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicOrI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicOrI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `AtomicXorI8` encoding")
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicXorI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicXorI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        let into = self.guest(into.register)?;
        let exchange = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: exchange,
                source: operand,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_W,
            registers: RegisterPair {
                destination: base,
                source: exchange,
            }
            .byte(),
            offset: displacement,
            immediate: i32::from(OP_XOR) | ATOMIC_FETCH,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: exchange,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicXorI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        let into = self.guest(into.register)?;
        let exchange = self.scratch(ScratchRegister::First)?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: exchange,
                source: operand,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_DW,
            registers: RegisterPair {
                destination: base,
                source: exchange,
            }
            .byte(),
            offset: displacement,
            immediate: i32::from(OP_XOR) | ATOMIC_FETCH,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: into,
                source: exchange,
            }
            .byte(),
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicXorI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicXorI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicExchangeI8` encoding"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicExchangeI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicExchangeI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI32Little {
            into: _,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_W,
            registers: RegisterPair {
                destination: base,
                source: operand,
            }
            .byte(),
            offset: displacement,
            immediate: ATOMIC_XCHG,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicExchangeI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI64Little {
            into: _,
            base,
            operand,
            displacement,
        } = *operands;
        let base = self.guest(base.register)?;
        let operand = self.guest(operand.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: STX | MODE_ATOMIC | SIZE_DW,
            registers: RegisterPair {
                destination: base,
                source: operand,
            }
            .byte(),
            offset: displacement,
            immediate: ATOMIC_XCHG,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicExchangeI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicExchangeI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMinI8` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMinI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMinI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI32Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMinI32Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMinI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI64Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMinI64Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMinI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMinI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMaxI8` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMaxI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMaxI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI32Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMaxI32Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMaxI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI64Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMaxI64Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicSignedMaxI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicSignedMaxI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMinI8` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMinI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMinI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI32Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMinI32Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMinI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI64Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMinI64Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMinI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMinI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI8 {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMaxI8` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI16Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMaxI16Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI16Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMaxI16Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI32Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMaxI32Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI32Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMaxI32Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI64Little {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMaxI64Little` encoding"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicUnsignedMaxI64Big {
            into: _,
            base: _,
            operand: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `AtomicUnsignedMaxI64Big` encoding"
        )
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::AtomicFence {} = *operands;
        bail!(Unsupported, "userspace BPF has no `AtomicFence` encoding")
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSplat8X128 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorSplat8X128`"
        )
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorLoadX128 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorLoadX128`"
        )
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorStoreX128 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorStoreX128`"
        )
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareEq8X128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorCompareEq8X128`"
        )
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorAndX128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorAndX128`"
        )
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorOrX128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorOrX128`"
        )
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorBitmask8X128 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorBitmask8X128`"
        )
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSwizzle8X128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorSwizzle8X128`"
        )
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftLeft8X128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShiftLeft8X128`"
        )
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightUnsigned8X128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShiftRightUnsigned8X128`"
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightSigned8X128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShiftRightSigned8X128`"
        )
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShuffle8X128 {
            into: _,
            lhs: _,
            rhs: _,
            mask: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShuffle8X128`"
        )
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareSlt8X128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorCompareSlt8X128`"
        )
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareSlteq8X128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorCompareSlteq8X128`"
        )
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareUlt8X128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorCompareUlt8X128`"
        )
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareUlteq8X128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorCompareUlteq8X128`"
        )
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSplat8X256 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorSplat8X256`"
        )
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorLoadX256 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorLoadX256`"
        )
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorStoreX256 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorStoreX256`"
        )
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareEq8X256 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorCompareEq8X256`"
        )
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorAndX256 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorAndX256`"
        )
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorOrX256 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorOrX256`"
        )
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorBitmask8X256 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorBitmask8X256`"
        )
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSwizzle8X256 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorSwizzle8X256`"
        )
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftLeft8X256 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShiftLeft8X256`"
        )
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightUnsigned8X256 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShiftRightUnsigned8X256`"
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightSigned8X256 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShiftRightSigned8X256`"
        )
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShuffle8X256 {
            into: _,
            lhs: _,
            rhs: _,
            mask: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShuffle8X256`"
        )
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSplat8X512 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorSplat8X512`"
        )
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorLoadX512 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorLoadX512`"
        )
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorStoreX512 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorStoreX512`"
        )
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorCompareEq8X512 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorCompareEq8X512`"
        )
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorAndX512 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorAndX512`"
        )
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorOrX512 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorOrX512`"
        )
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorBitmask8X512 { into: _, from: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorBitmask8X512`"
        )
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorSwizzle8X512 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorSwizzle8X512`"
        )
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftLeft8X512 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShiftLeft8X512`"
        )
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightUnsigned8X512 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShiftRightUnsigned8X512`"
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShiftRightSigned8X512 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShiftRightSigned8X512`"
        )
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorShuffle8X512 {
            into: _,
            lhs: _,
            rhs: _,
            mask: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorShuffle8X512`"
        )
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32O64 {
            value,
            base,
            displacement,
        } = *operands;
        let value = self.guest(value.register)?;
        let base = self.guest(base.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_B,
            registers: RegisterPair {
                destination: value,
                source: base,
            }
            .byte(),
            offset: displacement,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32O64 {
            value,
            base,
            displacement,
        } = *operands;
        let value = self.guest(value.register)?;
        let base = self.guest(base.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_B,
            registers: RegisterPair {
                destination: value,
                source: base,
            }
            .byte(),
            offset: displacement,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: value,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 8,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ARSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: value,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 8,
        })?;

        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32O64 {
            value,
            base,
            displacement,
        } = *operands;
        let value = self.guest(value.register)?;
        let base = self.guest(base.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_H,
            registers: RegisterPair {
                destination: value,
                source: base,
            }
            .byte(),
            offset: displacement,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32O64 {
            value,
            base,
            displacement,
        } = *operands;
        let value = self.guest(value.register)?;
        let base = self.guest(base.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_H,
            registers: RegisterPair {
                destination: value,
                source: base,
            }
            .byte(),
            offset: displacement,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: value,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 16,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ARSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: value,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 16,
        })?;

        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        let value = self.guest(value.register)?;
        let base = self.guest(base.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_W,
            registers: RegisterPair {
                destination: value,
                source: base,
            }
            .byte(),
            offset: displacement,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        let value = self.guest(value.register)?;
        let base = self.guest(base.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_DW,
            registers: RegisterPair {
                destination: value,
                source: base,
            }
            .byte(),
            offset: displacement,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore8O64 {
            value,
            base,
            displacement,
        } = *operands;
        let value = self.guest(value.register)?;
        let base = self.guest(base.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_B,
            registers: RegisterPair {
                destination: base,
                source: value,
            }
            .byte(),
            offset: displacement,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore16LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        let value = self.guest(value.register)?;
        let base = self.guest(base.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_H,
            registers: RegisterPair {
                destination: base,
                source: value,
            }
            .byte(),
            offset: displacement,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        let value = self.guest(value.register)?;
        let base = self.guest(base.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_W,
            registers: RegisterPair {
                destination: base,
                source: value,
            }
            .byte(),
            offset: displacement,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        let value = self.guest(value.register)?;
        let base = self.guest(base.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: STX | MODE_MEM | SIZE_DW,
            registers: RegisterPair {
                destination: base,
                source: value,
            }
            .byte(),
            offset: displacement,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32G64 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8U32G64` encoding")
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32G64 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8S32G64` encoding")
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32G64 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeU32G64` encoding"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32G64 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeS32G64` encoding"
        )
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeG64 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad32LeG64` encoding")
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeG64 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad64LeG64` encoding")
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore8G64 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore8G64` encoding")
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore16LeG64 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore16LeG64` encoding")
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore32LeG64 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore32LeG64` encoding")
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore64LeG64 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore64LeG64` encoding")
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64O32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad32LeS64O32` encoding"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64Z {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad32LeS64Z` encoding")
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64G32 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad32LeS64G32` encoding"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64G32Bne {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad32LeS64G32Bne` encoding"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64O64 {
            value,
            base,
            displacement,
        } = *operands;
        let value = self.guest(value.register)?;
        let base = self.guest(base.register)?;
        let displacement = Self::displacement(i64::from(displacement))?;
        self.encode(Insn {
            opcode: LDX | MODE_MEM | SIZE_W,
            registers: RegisterPair {
                destination: value,
                source: base,
            }
            .byte(),
            offset: displacement,
            immediate: 0,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_LSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: value,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 32,
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_ARSH | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: value,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate: WORD_BITS - 32,
        })?;

        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64G64 {
            value: _,
            memory: _,
            bound: _,
            address: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad32LeS64G64` encoding"
        )
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32BeS64O32 {
            value: _,
            base: _,
            displacement: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad32BeS64O32` encoding"
        )
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::VectorXorX128 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no non-integer register file for `VectorXorX128`"
        )
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32X32 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8U32X32` encoding")
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32X32 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8S32X32` encoding")
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32X32 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeU32X32` encoding"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32X32 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeS32X32` encoding"
        )
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeX32 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad32LeX32` encoding")
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeX32 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad64LeX32` encoding")
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64X32 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad32LeS64X32` encoding"
        )
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore8X32 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore8X32` encoding")
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore16LeX32 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore16LeX32` encoding")
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore32LeX32 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore32LeX32` encoding")
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore64LeX32 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore64LeX32` encoding")
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8U32X64 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8U32X64` encoding")
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad8S32X64 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad8S32X64` encoding")
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeU32X64 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeU32X64` encoding"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad16LeS32X64 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad16LeS32X64` encoding"
        )
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeX64 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad32LeX64` encoding")
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad64LeX64 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XLoad64LeX64` encoding")
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XLoad32LeS64X64 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(
            Unsupported,
            "userspace BPF has no `XLoad32LeS64X64` encoding"
        )
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore8X64 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore8X64` encoding")
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore16LeX64 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore16LeX64` encoding")
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore32LeX64 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore32LeX64` encoding")
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XStore64LeX64 {
            value: _,
            base: _,
            index: _,
            displacement: _,
            scale: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `XStore64LeX64` encoding")
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsgt32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xsgt32` encoding")
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsgteq32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xsgteq32` encoding")
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xugt32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xugt32` encoding")
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xugteq32 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xugteq32` encoding")
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsgt64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xsgt64` encoding")
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xsgteq64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xsgteq64` encoding")
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xugt64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xugt64` encoding")
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xugteq64 {
            into: _,
            lhs: _,
            rhs: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xugteq64` encoding")
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgt32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSGT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgteq32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JSGE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugt32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JGT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugteq32 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP32 | OP_JGE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgt64 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JSGT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXsgteq64 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JSGE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugt64 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JGT | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::BrIfXugteq64 { lhs, rhs, target } =
            *operands;
        let lhs = self.guest(lhs.register)?;
        let rhs = self.guest(rhs.register)?;
        let at = self.encode(Insn {
            opcode: JMP | OP_JGE | SOURCE_REGISTER,
            registers: RegisterPair {
                destination: lhs,
                source: rhs,
            }
            .byte(),
            offset: UNRESOLVED_TRANSFER,
            immediate: 0,
        })?;
        self.note(PendingTransfer {
            instruction: at,
            target_step: target,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemoryCopy {
            destination: _,
            source: _,
            count: _,
        } = *operands;
        bail!(Unsupported, "eBPF has no native `MemoryCopy` instruction")
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemoryMove {
            destination: _,
            source: _,
            count: _,
        } = *operands;
        bail!(Unsupported, "eBPF has no native `MemoryMove` instruction")
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemorySet {
            destination: _,
            fill: _,
            count: _,
        } = *operands;
        bail!(Unsupported, "eBPF has no native `MemorySet` instruction")
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemoryCompare {
            answer: _,
            lhs: _,
            rhs: _,
            count: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no native `MemoryCompare` instruction"
        )
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemoryCopy8 {
            destination: _,
            source: _,
        } = *operands;
        bail!(Unsupported, "eBPF has no native `MemoryCopy8` instruction")
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::MemoryCopy64 {
            destination: _,
            source: _,
        } = *operands;
        bail!(Unsupported, "eBPF has no native `MemoryCopy64` instruction")
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::DataAddress {
            into: _,
            target_index: _,
            target_offset: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF cannot materialize the linked-image address for `DataAddress`"
        )
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::FunctionAddress {
            into: _,
            target_index: _,
            target_offset: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF cannot materialize the linked-image address for `FunctionAddress`"
        )
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xlowbits32U6 {
            into: _,
            from: _,
            by: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xlowbits32U6` encoding")
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xlowbits64U6 {
            into: _,
            from: _,
            by: _,
        } = *operands;
        bail!(Unsupported, "userspace BPF has no `Xlowbits64U6` encoding")
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XaddBrIfXneq32I32 {
            lhs: _,
            by: _,
            rhs: _,
            landing: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no instruction for `XaddBrIfXneq32I32`"
        )
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::XaddBrIfXneq64I32 {
            lhs: _,
            by: _,
            rhs: _,
            landing: _,
        } = *operands;
        bail!(
            Unsupported,
            "eBPF has no instruction for `XaddBrIfXneq64I32`"
        )
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xacc32U32 { lhs: _, rhs: _ } =
            *operands;
        bail!(Unsupported, "eBPF has no instruction for `Xacc32U32`")
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xacc64U32 { lhs: _, rhs: _ } =
            *operands;
        bail!(Unsupported, "eBPF has no instruction for `Xacc64U32`")
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xand32U32 { lhs: _, rhs: _ } =
            *operands;
        bail!(Unsupported, "eBPF has no instruction for `Xand32U32`")
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::Xand64U32 { lhs: _, rhs: _ } =
            *operands;
        bail!(Unsupported, "eBPF has no instruction for `Xand64U32`")
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::EpipeRunHost {
            answer: _,
            return_slot: _,
            command_pointer: _,
            command_length: _,
        } = *operands;
        bail!(Unsupported, "eBPF has no ePipe host-run instruction")
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::RuntimeWorkRead { answer: _ } =
            *operands;
        bail!(Unsupported, "eBPF has no runtime work-read instruction")
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::RuntimeWorkAbort { target: _ } =
            *operands;
        bail!(Unsupported, "eBPF has no runtime work-abort instruction")
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::RuntimeWorkWake { target: _ } =
            *operands;
        bail!(
            Unsupported,
            "eBPF has no targeted runtime work-wake instruction"
        )
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::RuntimeWorkWakeCurrent {} = *operands;
        bail!(
            Unsupported,
            "eBPF has no current runtime work-wake instruction"
        )
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketDataLoad8Abs { answer, context, displacement } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketDataLoad8Abs.tag() as i16,
            immediate: displacement,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketDataLoad16BeAbs { answer, context, displacement } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketDataLoad16BeAbs.tag() as i16,
            immediate: displacement,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketDataLoad32BeAbs { answer, context, displacement } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketDataLoad32BeAbs.tag() as i16,
            immediate: displacement,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketDataLoad8Ind { answer, context, offset } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketDataLoad8Ind.tag() as i16,
            immediate: i32::from(self.guest(offset.register)?.number()),
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketDataLoad16BeInd { answer, context, offset } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketDataLoad16BeInd.tag() as i16,
            immediate: i32::from(self.guest(offset.register)?.number()),
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketDataLoad32BeInd { answer, context, offset } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketDataLoad32BeInd.tag() as i16,
            immediate: i32::from(self.guest(offset.register)?.number()),
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketMacLoad8Abs { answer, context, displacement } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketMacLoad8Abs.tag() as i16,
            immediate: displacement,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketMacLoad16BeAbs { answer, context, displacement } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketMacLoad16BeAbs.tag() as i16,
            immediate: displacement,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketMacLoad32BeAbs { answer, context, displacement } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketMacLoad32BeAbs.tag() as i16,
            immediate: displacement,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketMacLoad8Ind { answer, context, offset } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketMacLoad8Ind.tag() as i16,
            immediate: i32::from(self.guest(offset.register)?.number()),
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketMacLoad16BeInd { answer, context, offset } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketMacLoad16BeInd.tag() as i16,
            immediate: i32::from(self.guest(offset.register)?.number()),
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketMacLoad32BeInd { answer, context, offset } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketMacLoad32BeInd.tag() as i16,
            immediate: i32::from(self.guest(offset.register)?.number()),
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketNetworkLoad8Abs { answer, context, displacement } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketNetworkLoad8Abs.tag() as i16,
            immediate: displacement,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketNetworkLoad16BeAbs { answer, context, displacement } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketNetworkLoad16BeAbs.tag() as i16,
            immediate: displacement,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketNetworkLoad32BeAbs { answer, context, displacement } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketNetworkLoad32BeAbs.tag() as i16,
            immediate: displacement,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketNetworkLoad8Ind { answer, context, offset } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketNetworkLoad8Ind.tag() as i16,
            immediate: i32::from(self.guest(offset.register)?.number()),
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketNetworkLoad16BeInd { answer, context, offset } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketNetworkLoad16BeInd.tag() as i16,
            immediate: i32::from(self.guest(offset.register)?.number()),
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketNetworkLoad32BeInd { answer, context, offset } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketNetworkLoad32BeInd.tag() as i16,
            immediate: i32::from(self.guest(offset.register)?.number()),
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketDataStart { answer, context } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketDataStart.tag() as i16,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::PacketDataEnd { answer, context } = *operands;
        self.encode(Insn {
            opcode: NATIVE_PACKET,
            registers: RegisterPair {
                destination: self.guest(answer.register)?,
                source: self.guest(context.register)?,
            }.byte(),
            offset: Opcode::PacketDataEnd.tag() as i16,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }

    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opens while another stands open")
        }
        if self.opened_count == STEPS {
            bail!(OutOfMemory, "this machine holds no further record")
        }
        if REGISTERS > FRAME_POINTER.to_usize() {
            bail!(
                InvalidInput,
                "eBPF holds {FRAME_POINTER} writable registers and is asked for a guest file of {REGISTERS}"
            )
        }
        self.open = Some(record);
        self.record_slot = self.written;
        self.fixup_count = 0;
        self.steps = 0;
        self.frame_bytes = NO_FRAME_BYTES;
        self.frame_peak = NO_FRAME_BYTES;
        self.labels = [None; STEPS];
        Ok(())
    }

    #[inline]
    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a record closed with none open")
        };
        for index in 0..self.fixup_count {
            let Some(fixup) = self.fixups.get(index).copied() else {
                bail!(InvalidData, "a transfer is counted but never written")
            };
            let Some(landing) =
                self.labels.get(fixup.step.to_usize()).copied().flatten()
            else {
                bail!(
                    InvalidData,
                    "a transfer reaches step {}, which is never marked",
                    fixup.step
                )
            };
            let distance = i64::from(landing) - i64::from(fixup.at) - 1;
            let Ok(distance) = i16::try_from(distance) else {
                bail!(
                    InvalidData,
                    "a transfer reaches further than eBPF's signed halfword displacement spells"
                )
            };
            let Some(transfer) = self.code.get_mut(fixup.at.to_usize()) else {
                bail!(
                    InvalidData,
                    "a transfer names an instruction not written"
                )
            };
            transfer.offset = distance;
        }
        let (Some(count), Some(first)) = (
            self.written
                .checked_sub(self.record_slot)
                .and_then(u32::try_from_usize),
            u32::try_from_usize(self.record_slot),
        ) else {
            bail!(OutOfMemory, "this machine wrote past what a step can count")
        };
        let Some(slot) = self.opened.get_mut(self.opened_count) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        *slot = Opened {
            record,
            first,
            count,
            frame_bytes: self.frame_peak,
        };
        self.opened_count += 1;
        self.fixup_count = 0;
        Ok(count.to_usize().saturating_mul(INSTRUCTION_BYTES))
    }

    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        let Labeled { step } = labeled;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "a label arrived with no record open")
        })?;
        (step == self.steps).then_some(()).ok_or_else(|| {
            error!(
                InvalidInput,
                "a label names step {step} while standing before step {}",
                self.steps
            )
        })?;
        let Some(slot) = self.labels.get_mut(step.to_usize()) else {
            bail!(OutOfMemory, "this machine holds no further landing")
        };
        let Some(at) = u32::try_from_usize(self.written) else {
            bail!(OutOfMemory, "this machine wrote past what a step can count")
        };
        *slot = Some(at);
        Ok(())
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        let Called { record, machine: _ } = called;
        bail!(
            Unsupported,
            "record {record} is placed elsewhere, and eBPF has no cross-machine call instruction"
        )
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        let Trapped { refusal, .. } = trapped;
        let immediate = i32::try_from(refusal.code()).map_err(|_| {
            error!(InvalidInput, "the refusal status exceeds an eBPF word")
        })?;
        self.encode(Insn {
            opcode: ALU64 | OP_MOV | SOURCE_IMMEDIATE,
            registers: RegisterPair {
                destination: BpfRegister::R0,
                source: BpfRegister::R0,
            }
            .byte(),
            offset: 0,
            immediate,
        })?;
        self.encode(Insn {
            opcode: JMP | OP_EXIT,
            registers: 0,
            offset: 0,
            immediate: 0,
        })?;
        self.steps = self.steps.checked_add(1).ok_or_else(|| {
            error!(OutOfMemory, "a record carries more steps than an ordinal")
        })?;
        Ok(())
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<
    P: Program + ?Sized,
    const REGISTERS: usize,
    const STEPS: usize,
    const DEPTH: usize,
> Machine<P> for UbpfMachine<'_, REGISTERS, STEPS, DEPTH>
{
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        let Bounding { program, record } = bounding;
        program.length(record).to_usize()
    }
}

/// The low half of a register, which is what an eBPF exit answers.
///
/// A program's status is the low half of `r0` and the high half is not part
/// of the answer, so dropping it is the reading itself.
#[inline]
const fn low(value: u64) -> u32 {
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}

#[cfg(test)]
mod tests {
    use ::polyasm_format::{
        bank::IntegerFile,
        decode::{Fields, decoded},
        executable::Opcode,
        operands::carried,
        register::{Banked, Register},
    };
    use ::polytime_core::machine::{Labeled, Selecting};
    use ::polytime_machine_ebpf::{
        Insn, Selected,
        select::{Assembler, Slots},
    };
    use ::wasm_direct_core::error::ErrorKind;

    use super::{Emitter, Environment, UbpfMachine, UbpfMachineOptions};

    /// A typed constant and return write directly into this machine's arena
    /// and execute without an emitter wrapper standing between them.
    #[test]
    fn typed_rows_emit_and_run_from_the_native_arena() {
        let mut linear = [0_u8; 64];
        let mut machine = UbpfMachine::<8, 16, 1>::new(
            &mut linear,
            UbpfMachineOptions::default(),
        );
        Emitter::open(&mut machine, 0).expect("the record opens");
        Emitter::emit_Xconst64(
            &mut machine,
            &carried::Xconst64 {
                into: Banked {
                    register: Register::R0,
                    file: IntegerFile,
                },
                immediate: 42,
            },
        )
        .expect("the typed constant emits");
        Emitter::emit_Ret(&mut machine, &carried::Ret {})
            .expect("the typed return emits");
        Emitter::close(&mut machine).expect("the record closes");

        assert_eq!(machine.enter(0).expect("the record runs"), 42);
    }

    /// Fixed encodings stage their inputs before overwriting an aliased
    /// destination, so operand placement no longer chooses an instruction
    /// sequence inside an opcode body.
    #[test]
    fn fixed_encodings_preserve_aliased_operands() {
        let integer = |register| Banked {
            register,
            file: IntegerFile,
        };

        let mut linear = [0_u8; 64];
        let mut machine = UbpfMachine::<6, 32, 1>::new(
            &mut linear,
            UbpfMachineOptions::default(),
        );
        Emitter::open(&mut machine, 0).expect("the record opens");
        Emitter::emit_Xconst64(
            &mut machine,
            &carried::Xconst64 {
                into: integer(Register::R0),
                immediate: 7,
            },
        )
        .expect("the left operand emits");
        Emitter::emit_Xconst64(
            &mut machine,
            &carried::Xconst64 {
                into: integer(Register::R1),
                immediate: 3,
            },
        )
        .expect("the right operand emits");
        Emitter::emit_Xsub64(
            &mut machine,
            &carried::Xsub64 {
                into: integer(Register::R1),
                lhs: integer(Register::R0),
                rhs: integer(Register::R1),
            },
        )
        .expect("the aliased subtraction emits");
        Emitter::emit_Xmov(
            &mut machine,
            &carried::Xmov {
                into: integer(Register::R0),
                from: integer(Register::R1),
            },
        )
        .expect("the answer move emits");
        Emitter::emit_Ret(&mut machine, &carried::Ret {})
            .expect("the return emits");
        Emitter::close(&mut machine).expect("the record closes");

        assert_eq!(machine.enter(0).expect("the record runs"), 4);

        machine.forget();
        Emitter::open(&mut machine, 1).expect("the comparison record opens");
        Emitter::emit_Xconst64(
            &mut machine,
            &carried::Xconst64 {
                into: integer(Register::R0),
                immediate: 7,
            },
        )
        .expect("the comparison left operand emits");
        Emitter::emit_Xconst64(
            &mut machine,
            &carried::Xconst64 {
                into: integer(Register::R1),
                immediate: 7,
            },
        )
        .expect("the comparison right operand emits");
        Emitter::emit_Xeq64(
            &mut machine,
            &carried::Xeq64 {
                into: integer(Register::R0),
                lhs: integer(Register::R0),
                rhs: integer(Register::R1),
            },
        )
        .expect("the aliased comparison emits");
        Emitter::emit_Ret(&mut machine, &carried::Ret {})
            .expect("the comparison return emits");
        Emitter::close(&mut machine).expect("the comparison record closes");

        assert_eq!(machine.enter(1).expect("the comparison runs"), 1);
    }

    /// A fetching atomic stages the operand in a target-owned register, so
    /// its answer may name a distinct guest register without changing the
    /// address or the operand before the memory instruction executes.
    #[test]
    fn fixed_atomic_encoding_answers_outside_the_operand_register() {
        let integer = |register| Banked {
            register,
            file: IntegerFile,
        };
        let mut linear = [0_u8; 64];
        linear[..4].copy_from_slice(&5_u32.to_le_bytes());
        let mut machine = UbpfMachine::<6, 32, 1>::new(
            &mut linear,
            UbpfMachineOptions::default(),
        );
        Emitter::open(&mut machine, 0).expect("the atomic record opens");
        Emitter::emit_Xzero(
            &mut machine,
            &carried::Xzero {
                into: integer(Register::R1),
            },
        )
        .expect("the base emits");
        Emitter::emit_Xconst32(
            &mut machine,
            &carried::Xconst32 {
                into: integer(Register::R2),
                immediate: 3,
            },
        )
        .expect("the operand emits");
        Emitter::emit_AtomicAddI32Little(
            &mut machine,
            &carried::AtomicAddI32Little {
                into: integer(Register::R0),
                base: integer(Register::R1),
                operand: integer(Register::R2),
                displacement: 0,
            },
        )
        .expect("the fixed atomic emits");
        Emitter::emit_Ret(&mut machine, &carried::Ret {})
            .expect("the atomic return emits");
        Emitter::close(&mut machine).expect("the atomic record closes");

        assert_eq!(machine.enter(0).expect("the atomic record runs"), 5);
        assert_eq!(&machine.linear[..4], &8_u32.to_le_bytes());
    }

    /// A full unsigned word is staged as a fixed double-word constant before
    /// a wide operation, rather than selecting an immediate form from its
    /// value at emission time.
    #[test]
    fn fixed_wide_unsigned_immediate_preserves_its_high_bit() {
        let integer = |register| Banked {
            register,
            file: IntegerFile,
        };
        let mut linear = [0_u8; 64];
        let mut machine = UbpfMachine::<6, 32, 1>::new(
            &mut linear,
            UbpfMachineOptions::default(),
        );
        Emitter::open(&mut machine, 0).expect("the immediate record opens");
        Emitter::emit_Xone(
            &mut machine,
            &carried::Xone {
                into: integer(Register::R0),
            },
        )
        .expect("the left operand emits");
        Emitter::emit_Xadd64U32(
            &mut machine,
            &carried::Xadd64U32 {
                into: integer(Register::R0),
                from: integer(Register::R0),
                immediate: u32::MAX,
            },
        )
        .expect("the fixed wide addition emits");
        Emitter::emit_Ret(&mut machine, &carried::Ret {})
            .expect("the immediate return emits");
        Emitter::close(&mut machine).expect("the immediate record closes");
        machine.enter(0).expect("the immediate record runs");

        assert_eq!(
            Environment::registers(&mut machine)[0],
            u64::from(u32::MAX) + 1,
        );
    }

    /// Every host-runtime role absent from userspace BPF is refused by its
    /// own opcode entry and carries its own refusal.
    #[test]
    fn dedicated_host_runtime_rows_are_independently_refused() {
        let mut linear = [0_u8; 64];
        let mut machine = UbpfMachine::<8, 16, 1>::new(
            &mut linear,
            UbpfMachineOptions::default(),
        );
        let epipe = Emitter::emit_EpipeRunHost(
            &mut machine,
            &carried::EpipeRunHost {
                answer: Banked {
                    register: Register::R0,
                    file: IntegerFile,
                },
                return_slot: Banked {
                    register: Register::R1,
                    file: IntegerFile,
                },
                command_pointer: Banked {
                    register: Register::R2,
                    file: IntegerFile,
                },
                command_length: Banked {
                    register: Register::R3,
                    file: IntegerFile,
                },
            },
        )
        .expect_err("userspace BPF must refuse an ePipe host run");
        let read = Emitter::emit_RuntimeWorkRead(
            &mut machine,
            &carried::RuntimeWorkRead {
                answer: Banked {
                    register: Register::R4,
                    file: IntegerFile,
                },
            },
        )
        .expect_err("userspace BPF must refuse a runtime work read");
        let abort = Emitter::emit_RuntimeWorkAbort(
            &mut machine,
            &carried::RuntimeWorkAbort {
                target: Banked {
                    register: Register::R5,
                    file: IntegerFile,
                },
            },
        )
        .expect_err("userspace BPF must refuse a runtime work abort");
        let wake = Emitter::emit_RuntimeWorkWake(
            &mut machine,
            &carried::RuntimeWorkWake {
                target: Banked {
                    register: Register::R6,
                    file: IntegerFile,
                },
            },
        )
        .expect_err("userspace BPF must refuse a targeted runtime work wake");
        let wake_current = Emitter::emit_RuntimeWorkWakeCurrent(
            &mut machine,
            &carried::RuntimeWorkWakeCurrent {},
        )
        .expect_err("userspace BPF must refuse a current runtime work wake");

        assert!(matches!(epipe.kind(), ErrorKind::Unsupported));
        assert!(matches!(read.kind(), ErrorKind::Unsupported));
        assert!(matches!(abort.kind(), ErrorKind::Unsupported));
        assert!(matches!(wake.kind(), ErrorKind::Unsupported));
        assert!(matches!(wake_current.kind(), ErrorKind::Unsupported));
    }

    /// Every typed opcode reaches its direct body under every operand shape.
    ///
    /// This walks the registry rather than sampling it.  The canonical
    /// selector remains an independent support oracle, but its variable-width
    /// and alias-sensitive word stream is deliberately not an equality
    /// oracle: each direct method now owns one fixed encoding, including its
    /// staging words, for all aliases and policy settings.
    #[test]
    fn every_typed_row_reaches_its_fixed_encoding() {
        let arms = [Some(1_u32)];
        let option_sets = [
            UbpfMachineOptions {
                byte_swap: true,
                frame_bytes: 16 << 10,
                sign_extending_loads: true,
                signed_division: true,
            },
            UbpfMachineOptions {
                byte_swap: false,
                frame_bytes: 16 << 10,
                sign_extending_loads: false,
                signed_division: false,
            },
        ];
        let register_sets = [
            [
                Some(Register::R0),
                Some(Register::R1),
                Some(Register::R2),
                Some(Register::R3),
                Some(Register::R4),
                Some(Register::R5),
            ],
            [Some(Register::R0); 6],
            [
                Some(Register::R2),
                Some(Register::R1),
                Some(Register::R2),
                Some(Register::R3),
                Some(Register::R4),
                Some(Register::R5),
            ],
            [
                Some(Register::R1),
                Some(Register::R1),
                Some(Register::R2),
                Some(Register::R3),
                Some(Register::R4),
                Some(Register::R5),
            ],
        ];
        let mut walked = 0_usize;
        let mut executions = 0_usize;

        for opcode in (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag) {
            for options in option_sets {
                for mut registers in register_sets {
                    if matches!(
                        opcode,
                        Opcode::AtomicAddI32Little
                            | Opcode::AtomicAddI64Little
                            | Opcode::AtomicAndI32Little
                            | Opcode::AtomicAndI64Little
                            | Opcode::AtomicOrI32Little
                            | Opcode::AtomicOrI64Little
                            | Opcode::AtomicXorI32Little
                            | Opcode::AtomicXorI64Little
                    ) {
                        registers[0] = registers[2];
                    }
                    for immediate in [1_i64, -1_i64, i64::MAX] {
                        for auxiliary in [1_u32, u32::MAX] {
                            let decoded = decoded(&Fields {
                                opcode,
                                registers,
                                immediate,
                                auxiliary,
                                step: 1,
                                mask: 1,
                                landing: Some(1),
                                address: 1,
                                target_index: 1,
                                target_offset: 1,
                                arms: &arms,
                                site: 0,
                            });
                            let built = match decoded {
                                Ok(built) => built,
                                Err(_)
                                    if immediate != 1
                                        || auxiliary == u32::MAX =>
                                {
                                    continue;
                                }
                                Err(_) => {
                                    panic!("{opcode:?} cannot be assembled")
                                }
                            };

                            let mut linear = [0_u8; 64];
                            let mut machine = UbpfMachine::<6, 128, 1>::new(
                                &mut linear,
                                options,
                            );
                            let emission = machine.emission;
                            let mut selected = [Selected::default()];
                            let mut expected_words = [Insn::EMPTY; 128];
                            let expected = Emitter::select(
                                &machine,
                                Selecting {
                                    into: &mut selected,
                                    opcode: &built,
                                },
                            )
                            .and_then(|count| {
                                assert_eq!(
                                    count, 1,
                                    "{opcode:?} selected more than one row"
                                );
                                let distance = selected[0].target.map(|_| 0);
                                let mut assembler = Assembler::new(
                                    &emission,
                                    6,
                                    Slots::new(&mut expected_words),
                                    0,
                                );
                                assembler.lower(&selected[0], distance)
                            });

                            Emitter::open(&mut machine, 0)
                                .expect("the direct record opens");
                            let direct = Emitter::emit(&mut machine, &built)
                                .and_then(|()| {
                                    Emitter::emit_label(
                                        &mut machine,
                                        Labeled { step: 1 },
                                    )?;
                                    Emitter::close(&mut machine).map(|_| ())
                                });

                            if opcode == Opcode::Call {
                                assert!(
                                    direct.is_ok(),
                                    "a direct local call must retain its relocation"
                                );
                                assert!(
                                    matches!(
                                        expected
                                            .as_ref()
                                            .map_err(|error| error.kind()),
                                        Err(ErrorKind::Unsupported)
                                    ),
                                    "the selection road must retain its unresolved-call refusal"
                                );
                            } else {
                                match (expected, direct) {
                                    (Ok(()), Ok(())) => {}
                                    (Err(expected), Ok(())) => assert!(
                                        matches!(
                                            expected.kind(),
                                            ErrorKind::Unsupported
                                                | ErrorKind::InvalidInput
                                        ),
                                        "{opcode:?} directly encoded a canonical failure of another kind: {expected}",
                                    ),
                                    (Err(expected), Err(direct)) => assert_eq!(
                                        expected.kind(),
                                        direct.kind(),
                                        "{opcode:?} refused for a different reason",
                                    ),
                                    (Ok(()), Err(direct)) => panic!(
                                        "{opcode:?} refused a canonically supported row: {direct}"
                                    ),
                                }
                            }
                            executions += 1;
                        }
                    }
                }
            }
            walked += 1;
        }

        assert_eq!(walked, 603, "the registry walk omitted a typed row");
        assert!(
            executions > 603 * option_sets.len() * register_sets.len(),
            "the policy/register/immediate matrix omitted its wide operands"
        );
    }
}
