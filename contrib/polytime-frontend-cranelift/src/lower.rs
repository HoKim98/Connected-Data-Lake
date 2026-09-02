//! Turning optimized Cranelift IR into PolyASM instruction records.
//!
//! Nothing here decides what to keep. The mid-end already did, so this module
//! places what survived into registers and frames it. Two consequences are
//! what the tests read: a record takes no frame, because every local reached
//! this point as an SSA value; and a call stays one instruction, because a
//! record-to-record reference is a relocated target, resolved without
//! materializing an address into a register and jumping through it.

use ::alloc::{collections::BTreeMap, vec, vec::Vec};
use ::cranelift_codegen::ir::{
    Block, Function, InstructionData, Opcode as ClifOpcode, Value,
    condcodes::IntCC, types,
};
use ::polyasm_format::executable::{
    InstructionRecord, InstructionStream, Opcode, PACKED_REGISTER_BITS,
    PACKED_REGISTER_MASK, Relocation, RelocationKind, RelocationTarget,
};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

use crate::consts::TARGET_BYTES;
pub use crate::consts::{OPCODE_ADVANCE, OPERAND_OFFSET, REGISTER_LIMIT};
use crate::{build::record_of, options::Options};

/// Answers a wire-format refusal in the failure vocabulary every crate here
/// shares, so nothing below defines a second one.
pub fn wire<T>(answer: ::polyasm_format::result::Result<T>) -> Result<T> {
    match answer {
        Ok(value) => Ok(value),
        Err(_) => {
            bail!(InvalidData, "the PolyASM wire format refused a record")
        }
    }
}

/// Where one value is defined and where it is last read, in linear order.
pub type LiveRanges = BTreeMap<Value, (usize, usize)>;

/// The linear span one loop covers, as a head and a tail.
pub type LoopSpans = Vec<(usize, usize)>;

/// One record's emitted PolyASM, and everything the image needs to place it.
#[derive(Clone, Debug, Default)]
pub struct Lowered {
    /// The framed instructions, in order.
    pub records: Vec<InstructionRecord>,
    /// The record-to-record references the image resolves.
    pub relocations: Vec<Relocation>,
}

#[derive(Clone, Debug)]
struct Emitted {
    call: Option<u32>,
    field: Option<usize>,
    label: Option<usize>,
    opcode: Opcode,
    operands: Vec<u8>,
}

fn packed(destination: u8, left: u8, right: u8) -> [u8; 2] {
    // SAFETY: `PACKED_REGISTER_MASK` is the low `PACKED_REGISTER_BITS` bits
    // and `PACKED_REGISTER_BITS` is five, so the mask is thirty-one.
    let mask =
        unsafe { u8::from_usize_unchecked(PACKED_REGISTER_MASK.to_usize()) };
    let bits = u16::from(destination & mask)
        | (u16::from(left & mask) << PACKED_REGISTER_BITS)
        | (u16::from(right & mask) << (2 * PACKED_REGISTER_BITS));
    bits.to_le_bytes()
}

/// Answers where every value lives and which spans are loops.
///
/// The instruction map is read by the handle `layout` hands out for the same
/// function, so the read is total: an `Inst` is a name the data-flow graph
/// minted, and not an offset this pass computed. `cranelift-codegen` exposes
/// its instruction map through `Index` alone, so a fallible read of it has no
/// spelling, and the handle's origin is what stands in for one.
fn ranges(function: &Function) -> Result<(LiveRanges, LoopSpans)> {
    let mut starts: BTreeMap<Block, usize> = BTreeMap::new();
    let mut index = 0;
    for block in function.layout.blocks() {
        starts.insert(block, index);
        index += 1;
        for _ in function.layout.block_insts(block) {
            index += 1;
        }
    }
    let mut live: LiveRanges = LiveRanges::new();
    let touch = |live: &mut LiveRanges, value: Value, at: usize| {
        live.entry(value)
            .and_modify(|range| {
                range.0 = range.0.min(at);
                range.1 = Ord::max(range.1, at);
            })
            .or_insert((at, at));
    };
    let mut loops = LoopSpans::new();
    let mut index = 0;
    for block in function.layout.blocks() {
        for parameter in function.dfg.block_params(block) {
            touch(&mut live, *parameter, index);
        }
        index += 1;
        for instruction in function.layout.block_insts(block) {
            for argument in function.dfg.inst_args(instruction) {
                touch(&mut live, *argument, index);
            }
            for result in function.dfg.inst_results(instruction) {
                touch(&mut live, *result, index);
            }
            for call in function.dfg.insts[instruction].branch_destination(
                &function.dfg.jump_tables,
                &function.dfg.exception_tables,
            ) {
                for argument in call.args(&function.dfg.value_lists) {
                    if let Some(value) = argument.as_value() {
                        touch(&mut live, value, index);
                    }
                }
                let destination = call.block(&function.dfg.value_lists);
                match starts.get(&destination) {
                    Some(start) if *start <= index => {
                        loops.push((*start, index))
                    }
                    Some(_) => {}
                    None => bail!(
                        InvalidData,
                        "a branch named a block outside the layout"
                    ),
                }
            }
            index += 1;
        }
    }
    for _ in 0..loops.len() + 1 {
        let mut moved = false;
        for (head, tail) in &loops {
            for range in live.values_mut() {
                if range.0 < *head && range.1 >= *head && range.1 < *tail {
                    range.1 = *tail;
                    moved = true;
                }
                if range.1 > *tail && range.0 <= *tail && range.0 > *head {
                    range.0 = *head;
                    moved = true;
                }
            }
        }
        if !moved {
            break;
        }
    }
    Ok((live, loops))
}

fn allocate<const REGISTERS: usize>(
    function: &Function,
    options: &Options,
) -> Result<BTreeMap<Value, u8>> {
    if REGISTERS > REGISTER_LIMIT {
        bail!(InvalidInput, "a record cannot name that many registers")
    }
    let scratch = usize::from(options.scratch_registers);
    if scratch + 1 >= REGISTERS {
        bail!(
            InvalidInput,
            "the scratch reservation leaves nothing to allocate"
        )
    }
    let (live, _) = ranges(function)?;
    let mut ordered: Vec<(Value, (usize, usize))> =
        live.iter().map(|(value, range)| (*value, *range)).collect();
    ordered.sort_by_key(|(value, range)| (range.0, range.1, *value));
    let mut taken = [None; REGISTERS];
    let mut assignment = BTreeMap::new();
    for (value, range) in ordered {
        match function.dfg.value_type(value) {
            types::I8 | types::I16 | types::I32 | types::I64 => {}
            _ => bail!(
                Unsupported,
                "a value carries a type PolyASM has no register for"
            ),
        }
        let mut chosen = None;
        for (register, held) in
            taken.iter_mut().enumerate().take(REGISTERS - scratch)
        {
            if register == usize::from(options.result_register) {
                continue;
            }
            let free = match held {
                None => true,
                Some((_, end)) => *end < range.0,
            };
            if free {
                *held = Some((value, range.1));
                chosen = u8::try_from_usize(register);
                if chosen.is_none() {
                    bail!(
                        InvalidData,
                        "a register file wider than a register number is walked"
                    )
                }
                break;
            }
        }
        match chosen {
            Some(register) => {
                assignment.insert(value, register);
            }
            None => bail!(
                OutOfMemory,
                "a record wants more registers than the machine carries"
            ),
        }
    }
    Ok(assignment)
}

struct Emitter<'a, const REGISTERS: usize> {
    assignment: BTreeMap<Value, u8>,
    emitted: Vec<Emitted>,
    function: &'a Function,
    labels: Vec<Option<usize>>,
    options: &'a Options,
}

impl<'a, const REGISTERS: usize> Emitter<'a, REGISTERS> {
    #[inline]
    fn label(&mut self, at: usize) -> usize {
        self.labels.push(Some(at));
        self.labels.len() - 1
    }

    #[inline]
    fn scratch(&self, index: u8) -> u8 {
        // SAFETY: an emitter is built only after `allocate` refused every
        // `REGISTERS` above `REGISTER_LIMIT`, which is thirty-two because
        // that is all `PACKED_REGISTER_BITS` can name.
        let registers = unsafe { u8::from_usize_unchecked(REGISTERS) };
        registers.wrapping_sub(1).wrapping_sub(index)
    }

    #[inline]
    fn register(&self, value: Value) -> Result<u8> {
        match self.assignment.get(&value) {
            Some(register) => Ok(*register),
            None => bail!(InvalidData, "a value reached emission unallocated"),
        }
    }

    fn push(&mut self, opcode: Opcode, operands: Vec<u8>) {
        self.emitted.push(Emitted {
            call: None,
            field: None,
            label: None,
            opcode,
            operands,
        })
    }

    fn push_target(
        &mut self,
        opcode: Opcode,
        operands: Vec<u8>,
        label: usize,
        field: usize,
    ) {
        self.emitted.push(Emitted {
            call: None,
            field: Some(field),
            label: Some(label),
            opcode,
            operands,
        })
    }

    fn push_call(
        &mut self,
        opcode: Opcode,
        operands: Vec<u8>,
        record: u32,
        field: usize,
    ) {
        self.emitted.push(Emitted {
            call: Some(record),
            field: Some(field),
            label: None,
            opcode,
            operands,
        })
    }

    fn constant(&mut self, register: u8, value: i64) {
        match value {
            0 => self.push(Opcode::Xzero, vec![register]),
            1 => self.push(Opcode::Xone, vec![register]),
            _ => {
                let mut operands = vec![register];
                operands.extend_from_slice(&value.to_le_bytes());
                self.push(Opcode::Xconst64, operands)
            }
        }
    }

    fn moves(&mut self, pairs: &[(u8, u8)]) -> Result<()> {
        let mut pending: Vec<(u8, u8)> = pairs
            .iter()
            .copied()
            .filter(|(destination, source)| destination != source)
            .collect();
        while !pending.is_empty() {
            let ready = pending.iter().position(|(destination, _)| {
                !pending.iter().any(|(_, source)| source == destination)
            });
            match ready {
                Some(index) => {
                    let (destination, source) = pending.remove(index);
                    self.push(Opcode::Xmov, vec![destination, source])
                }
                None => {
                    if self.options.scratch_registers == 0 {
                        bail!(
                            OutOfMemory,
                            "a cycle of edge moves wants a scratch register"
                        )
                    }
                    let scratch = self.scratch(0);
                    let Some((destination, source)) = pending.first().copied()
                    else {
                        bail!(InvalidData, "a cycle of edge moves is empty")
                    };
                    self.push(Opcode::Xmov, vec![scratch, source]);
                    for entry in pending.iter_mut() {
                        if entry.1 == source {
                            entry.1 = scratch;
                        }
                    }
                    let _ = destination;
                }
            }
        }
        Ok(())
    }

    fn edge(
        &mut self,
        call: &::cranelift_codegen::ir::BlockCall,
    ) -> Result<usize> {
        let destination = call.block(&self.function.dfg.value_lists);
        let parameters = self.function.dfg.block_params(destination);
        let mut pairs = Vec::with_capacity(parameters.len());
        for (parameter, argument) in parameters
            .iter()
            .zip(call.args(&self.function.dfg.value_lists))
        {
            match argument.as_value() {
                Some(value) => {
                    let into = self.register(*parameter)?;
                    let from = self.register(value)?;
                    pairs.push((into, from))
                }
                None => bail!(
                    Unsupported,
                    "an edge carries an argument PolyASM has no place for"
                ),
            }
        }
        self.moves(&pairs)?;
        Ok(destination.as_u32().to_usize())
    }

    fn compare(
        &mut self,
        condition: IntCC,
        wide: bool,
    ) -> Result<(Opcode, bool)> {
        let (narrow, broad, swap) = match condition {
            IntCC::Equal => (Opcode::Xeq32, Opcode::Xeq64, false),
            IntCC::NotEqual => (Opcode::Xneq32, Opcode::Xneq64, false),
            IntCC::SignedLessThan => (Opcode::Xslt32, Opcode::Xslt64, false),
            IntCC::SignedGreaterThan => (Opcode::Xslt32, Opcode::Xslt64, true),
            IntCC::SignedLessThanOrEqual => {
                (Opcode::Xslteq32, Opcode::Xslteq64, false)
            }
            IntCC::SignedGreaterThanOrEqual => {
                (Opcode::Xslteq32, Opcode::Xslteq64, true)
            }
            IntCC::UnsignedLessThan => (Opcode::Xult32, Opcode::Xult64, false),
            IntCC::UnsignedGreaterThan => {
                (Opcode::Xult32, Opcode::Xult64, true)
            }
            IntCC::UnsignedLessThanOrEqual => {
                (Opcode::Xulteq32, Opcode::Xulteq64, false)
            }
            IntCC::UnsignedGreaterThanOrEqual => {
                (Opcode::Xulteq32, Opcode::Xulteq64, true)
            }
        };
        Ok((if wide { broad } else { narrow }, swap))
    }

    fn binary(
        &mut self,
        opcode: ClifOpcode,
        destination: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let lowered = match opcode {
            ClifOpcode::Iadd => Opcode::Xadd64,
            ClifOpcode::Isub => Opcode::Xsub64,
            ClifOpcode::Imul => Opcode::XMul64,
            ClifOpcode::Band => Opcode::XBand64,
            ClifOpcode::Bor => Opcode::XBor64,
            ClifOpcode::Bxor => Opcode::XBxor64,
            ClifOpcode::Ishl => Opcode::Xshl64,
            ClifOpcode::Ushr => Opcode::Xshr64U,
            ClifOpcode::Sshr => Opcode::Xshr64S,
            _ => bail!(
                Unsupported,
                "a binary instruction has no PolyASM spelling"
            ),
        };
        let operands = packed(destination, left, right).to_vec();
        self.push(lowered, operands);
        Ok(())
    }

    fn access(&mut self, opcode: ClifOpcode, wide: bool) -> Result<Opcode> {
        match (opcode, wide) {
            (ClifOpcode::Load, true) => Ok(Opcode::XLoad64LeO32),
            (ClifOpcode::Load, false) => Ok(Opcode::XLoad32LeO32),
            (ClifOpcode::Uload8, _) => Ok(Opcode::XLoad8U32O32),
            (ClifOpcode::Sload8, _) => Ok(Opcode::XLoad8S32O32),
            (ClifOpcode::Uload16, _) => Ok(Opcode::XLoad16LeU32O32),
            (ClifOpcode::Sload16, _) => Ok(Opcode::XLoad16LeS32O32),
            (ClifOpcode::Uload32, _) | (ClifOpcode::Sload32, _) => {
                Ok(Opcode::XLoad32LeO32)
            }
            (ClifOpcode::Store, true) => Ok(Opcode::XStore64LeO32),
            (ClifOpcode::Store, false) => Ok(Opcode::XStore32LeO32),
            (ClifOpcode::Istore8, _) => Ok(Opcode::XStore8O32),
            (ClifOpcode::Istore16, _) => Ok(Opcode::XStore16LeO32),
            (ClifOpcode::Istore32, _) => Ok(Opcode::XStore32LeO32),
            _ => bail!(Unsupported, "an access has no PolyASM spelling"),
        }
    }

    fn extend(
        &mut self,
        opcode: ClifOpcode,
        source: types::Type,
        destination: u8,
        from: u8,
    ) -> Result<()> {
        let lowered = match (opcode, source) {
            (ClifOpcode::Uextend, types::I8) => Opcode::Zext8,
            (ClifOpcode::Uextend, types::I16) => Opcode::Zext16,
            (ClifOpcode::Uextend, types::I32) => Opcode::Zext32,
            (ClifOpcode::Sextend, types::I8) => Opcode::Sext8,
            (ClifOpcode::Sextend, types::I16) => Opcode::Sext16,
            (ClifOpcode::Sextend, types::I32) => Opcode::Sext32,
            (ClifOpcode::Ireduce, _) => Opcode::Xmov,
            _ => bail!(Unsupported, "an extension has no PolyASM spelling"),
        };
        self.push(lowered, vec![destination, from]);
        Ok(())
    }

    #[inline]
    fn immediate(&mut self, register: u8, value: i64) {
        self.constant(register, value)
    }

    /// Lowers one instruction the walk has reached.
    ///
    /// The instruction map is read by the handle the caller walked out of the
    /// same function's layout, so the read is total for the reason
    /// [`ranges`] records: an `Inst` names an instruction the graph holds,
    /// and `cranelift-codegen` publishes that map through `Index` alone.
    fn instruction(
        &mut self,
        instruction: ::cranelift_codegen::ir::Inst,
    ) -> Result<()> {
        let data = self.function.dfg.insts[instruction];
        let results = self.function.dfg.inst_results(instruction);
        let answered = || {
            results
                .first()
                .copied()
                .ok_or_else(|| error!(InvalidData, "a step answers nothing"))
        };
        match data {
            InstructionData::UnaryImm {
                opcode: ClifOpcode::Iconst,
                imm,
            } => {
                let destination = self.register(answered()?)?;
                self.constant(destination, imm.bits());
                Ok(())
            }
            InstructionData::Unary { opcode, arg } => {
                let destination = self.register(answered()?)?;
                let from = self.register(arg)?;
                let source = self.function.dfg.value_type(arg);
                self.extend(opcode, source, destination, from)
            }
            InstructionData::Binary { opcode, args } => {
                let destination = self.register(answered()?)?;
                let [left_value, right_value] = args;
                let left = self.register(left_value)?;
                let right = self.register(right_value)?;
                self.binary(opcode, destination, left, right)
            }
            InstructionData::BinaryImm64 { opcode, arg, imm } => {
                let destination = self.register(answered()?)?;
                let left = self.register(arg)?;
                let scratch = self.scratch(1);
                self.immediate(scratch, imm.bits());
                let opcode = match opcode {
                    ClifOpcode::IaddImm => ClifOpcode::Iadd,
                    ClifOpcode::ImulImm => ClifOpcode::Imul,
                    ClifOpcode::BandImm => ClifOpcode::Band,
                    ClifOpcode::BorImm => ClifOpcode::Bor,
                    ClifOpcode::BxorImm => ClifOpcode::Bxor,
                    ClifOpcode::IshlImm => ClifOpcode::Ishl,
                    ClifOpcode::UshrImm => ClifOpcode::Ushr,
                    ClifOpcode::SshrImm => ClifOpcode::Sshr,
                    other => other,
                };
                self.binary(opcode, destination, left, scratch)
            }
            InstructionData::IntCompare { args, cond, .. } => {
                let destination = self.register(answered()?)?;
                let [first, second] = args;
                let wide = self.function.dfg.value_type(first) == types::I64;
                let (opcode, swap) = self.compare(cond, wide)?;
                let (left_value, right_value) = if swap {
                    (second, first)
                } else {
                    (first, second)
                };
                let left = self.register(left_value)?;
                let right = self.register(right_value)?;
                let operands = packed(destination, left, right).to_vec();
                self.push(opcode, operands);
                Ok(())
            }
            InstructionData::IntCompareImm { arg, cond, imm, .. } => {
                let destination = self.register(answered()?)?;
                let wide = self.function.dfg.value_type(arg) == types::I64;
                let (opcode, swap) = self.compare(cond, wide)?;
                let scratch = self.scratch(1);
                self.immediate(scratch, imm.bits());
                let source = self.register(arg)?;
                let (left, right) = if swap {
                    (scratch, source)
                } else {
                    (source, scratch)
                };
                let operands = packed(destination, left, right).to_vec();
                self.push(opcode, operands);
                Ok(())
            }
            InstructionData::Load {
                opcode,
                arg,
                offset,
                ..
            } => {
                let answer = answered()?;
                let destination = self.register(answer)?;
                let wide = self.function.dfg.value_type(answer) == types::I64;
                let lowered = self.access(opcode, wide)?;
                let address = self.register(arg)?;
                let mut operands = vec![destination, address];
                let displacement: i32 = offset.into();
                operands.extend_from_slice(&displacement.to_le_bytes());
                self.push(lowered, operands);
                Ok(())
            }
            InstructionData::Store {
                opcode,
                args,
                offset,
                ..
            } => {
                let [source_value, address_value] = args;
                let wide =
                    self.function.dfg.value_type(source_value) == types::I64;
                let lowered = self.access(opcode, wide)?;
                let source = self.register(source_value)?;
                let address = self.register(address_value)?;
                let mut operands = vec![address];
                let displacement: i32 = offset.into();
                operands.extend_from_slice(&displacement.to_le_bytes());
                operands.push(source);
                self.push(lowered, operands);
                Ok(())
            }
            InstructionData::Call { args, func_ref, .. } => {
                let Some(external) = self
                    .function
                    .dfg
                    .ext_funcs
                    .get(func_ref)
                    .map(|ext| &ext.name)
                else {
                    bail!(Unsupported, "a call names no external function")
                };
                let record = match record_of(self.function, external) {
                    Some(record) => record,
                    None => bail!(
                        Unsupported,
                        "a call names something outside the unit"
                    ),
                };
                let arguments = args.as_slice(&self.function.dfg.value_lists);
                if arguments.len() != 1 {
                    bail!(
                        Unsupported,
                        "a call carries an arity PolyASM has no spelling for"
                    )
                }
                let Some(first) = arguments.first().copied() else {
                    bail!(Unsupported, "a call carries no argument")
                };
                let argument = self.register(first)?;
                let answer = self.options.result_register;
                let mut operands = vec![argument];
                operands.extend_from_slice(&0_i32.to_le_bytes());
                self.push_call(Opcode::Call1, operands, record, 1);
                if let Some(result) = results.first() {
                    let destination = self.register(*result)?;
                    self.moves(&[(destination, answer)])?;
                }
                Ok(())
            }
            InstructionData::Jump { destination, .. } => {
                let label = self.edge(&destination)?;
                self.push_target(
                    Opcode::Jump,
                    0_i32.to_le_bytes().to_vec(),
                    label,
                    0,
                );
                Ok(())
            }
            InstructionData::Brif { arg, blocks, .. } => {
                let condition = self.register(arg)?;
                let taken = self.emitted.len();
                let mut operands = vec![condition];
                operands.extend_from_slice(&0_i32.to_le_bytes());
                self.push_target(Opcode::BrIf, operands, usize::MAX, 1);
                let [then_call, else_call] = &blocks;
                let otherwise = self.edge(else_call)?;
                self.push_target(
                    Opcode::Jump,
                    0_i32.to_le_bytes().to_vec(),
                    otherwise,
                    0,
                );
                let resume = self.label(self.emitted.len());
                let then = self.edge(then_call)?;
                self.push_target(
                    Opcode::Jump,
                    0_i32.to_le_bytes().to_vec(),
                    then,
                    0,
                );
                let Some(step) = self.emitted.get_mut(taken) else {
                    bail!(InvalidData, "a branch is never written down")
                };
                step.label = Some(resume);
                Ok(())
            }
            InstructionData::MultiAry {
                opcode: ClifOpcode::Return,
                args,
            } => {
                let arguments = args.as_slice(&self.function.dfg.value_lists);
                let answer = self.options.result_register;
                if let Some(value) = arguments.first() {
                    let source = self.register(*value)?;
                    self.moves(&[(answer, source)])?;
                }
                self.push(Opcode::Ret, Vec::new());
                Ok(())
            }
            InstructionData::NullAry {
                opcode: ClifOpcode::Nop,
            } => {
                self.push(Opcode::Nop, Vec::new());
                Ok(())
            }
            _ => bail!(
                Unsupported,
                "an instruction survived the mid-end with no PolyASM spelling"
            ),
        }
    }
}

/// Lowers one optimized Cranelift function into PolyASM instruction records.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "clif_lower",
    level = tracing::Level::INFO,
    skip(function, options),
    err(Display),
))]
pub fn lower<const REGISTERS: usize>(
    function: &Function,
    options: &Options,
) -> Result<Lowered> {
    if !function.sized_stack_slots.is_empty()
        || !function.dynamic_stack_slots.is_empty()
    {
        bail!(
            InvalidData,
            "a raised record took a frame, so a local never reached SSA"
        )
    }
    let assignment = allocate::<REGISTERS>(function, options)?;
    let mut emitter = Emitter::<REGISTERS> {
        assignment,
        emitted: Vec::new(),
        function,
        labels: vec![None; function.dfg.blocks.len()],
        options,
    };

    if let Some(entry) = function.layout.entry_block()
        && let Some(parameter) = function.dfg.block_params(entry).first()
    {
        let into = emitter.register(*parameter)?;
        emitter.moves(&[(into, options.result_register)])?;
    }

    for block in function.layout.blocks() {
        let at = emitter.emitted.len();
        let Some(label) = emitter.labels.get_mut(block.as_u32().to_usize())
        else {
            bail!(InvalidData, "a block names a landing there is no room for")
        };
        *label = Some(at);
        for instruction in function.layout.block_insts(block) {
            emitter.instruction(instruction)?;
        }
    }

    let Emitter {
        emitted, labels, ..
    } = emitter;

    let mut pcs = Vec::with_capacity(emitted.len() + 1);
    let mut pc = 0_u32;
    for entry in &emitted {
        pcs.push(pc);
        let Some(operands) = u16::try_from_usize(entry.operands.len()) else {
            bail!(InvalidData, "a step names more operands than it can count")
        };
        pc = pc.saturating_add(u32::from(OPCODE_ADVANCE + operands));
    }
    pcs.push(pc);

    let mut records = Vec::with_capacity(emitted.len());
    let mut calls = Vec::new();
    for (index, entry) in emitted.iter().enumerate() {
        let mut operands = entry.operands.clone();
        match (entry.field, entry.call, entry.label) {
            (Some(field), Some(record), _) => {
                calls.push((index, field, record))
            }
            (Some(field), None, Some(label)) => {
                let target = match labels
                    .get(label)
                    .copied()
                    .flatten()
                    .and_then(|target| pcs.get(target).copied())
                {
                    Some(target) => target,
                    None => bail!(
                        InvalidData,
                        "a branch named a place that is never emitted"
                    ),
                };
                let Some(here) = pcs.get(index).copied() else {
                    bail!(InvalidData, "a branch sits at no program counter")
                };
                let displacement = i64::from(target) - i64::from(here);
                let displacement = match i32::try_from(displacement) {
                    Ok(displacement) => displacement,
                    Err(_) => bail!(
                        InvalidData,
                        "a branch reaches past a PolyASM target"
                    ),
                };
                let Some(room) = field
                    .checked_add(TARGET_BYTES)
                    .and_then(|end| operands.get_mut(field..end))
                else {
                    bail!(InvalidData, "a branch names an operand it has not")
                };
                room.copy_from_slice(&displacement.to_le_bytes());
            }
            _ => {}
        }
        let Some(operand_count) = u16::try_from_usize(operands.len()) else {
            bail!(InvalidData, "a step names more operands than it can count")
        };
        let advance = OPCODE_ADVANCE + operand_count;
        records.push(wire(InstructionRecord::new(
            entry.opcode,
            advance,
            OPERAND_OFFSET,
            operands,
        ))?);
    }

    let stream = wire(InstructionStream::new(&records))?;
    let mut relocations = Vec::with_capacity(calls.len());
    for (index, field, record) in calls {
        let offset = match stream.operand_wire_offset(index, field) {
            Some(offset) => offset,
            None => bail!(InvalidData, "a call names an operand off the wire"),
        };
        let Some(here) = pcs.get(index).copied() else {
            bail!(InvalidData, "a call sits at no program counter")
        };
        relocations.push(Relocation::new(
            offset,
            here,
            RelocationKind::PcRelative32,
            RelocationTarget::Function,
            "",
            0,
            record,
            0,
        ));
    }
    Ok(Lowered {
        records,
        relocations,
    })
}
