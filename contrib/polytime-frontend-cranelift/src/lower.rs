//! Turning optimized Cranelift IR into PolyASM instruction records.
//!
//! Nothing here decides what to keep. The mid-end decides that, so this
//! module places what survives into registers and frames it. Two consequences
//! are what the tests read: a record takes no frame, because every local
//! arrives here as an SSA value; and a call stays one instruction, because a
//! record-to-record reference is a relocated target, resolved without
//! materializing an address into a register and jumping through it.

use ::alloc::{collections::BTreeMap, vec, vec::Vec};
use ::cranelift_codegen::ir::{
    Block, Function, InstructionData, Opcode as ClifOpcode, Value,
    condcodes::{FloatCC, IntCC},
    types,
};
use ::polyasm_format::bank::Bank;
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

/// How many argument registers the calls of one function claim.
///
/// The record's own arguments claim the same registers, counted beside this
/// where the allocation reads both: a body reads its arguments out of
/// registers zero upward before it writes anything, so a value the allocation
/// put there would be overwritten by the homing that runs first.
///
/// A PolyASM call names its arguments in registers zero upward, so those
/// registers belong to every call in the body and to no value the allocation
/// would otherwise put there. Reserving the widest call's worth, and only
/// that, leaves a body with no call and a body with a one-argument call the
/// whole file beneath the scratch pair.
fn call_width(function: &Function) -> usize {
    let mut widest = 0;
    for block in function.layout.blocks() {
        for instruction in function.layout.block_insts(block) {
            if let InstructionData::Call { args, .. } =
                function.dfg.insts[instruction]
            {
                let arity = args.len(&function.dfg.value_lists);
                widest = widest.max(arity);
            }
        }
    }
    widest
}

/// Which PolyASM register file one Cranelift type lives in.
///
/// PolyASM keeps integers and floats in separate files addressed by the same
/// operand byte, and the opcode is what says which file a number means. A
/// number therefore stands for two registers at once, one per file, so the
/// allocation below walks two arrays and a float and an integer may hold the
/// same number without either seeing the other.
///
/// Nothing is answered for a vector or a wide integer. PolyASM carries a
/// vector file, so refusing one is a lowering this crate has yet to write and
/// not a shape the format lacks; the refusal that reads this stands at the
/// allocation, where the value that asked is nameable.
///
/// That the two files are two is the one claim in this module no test in this
/// tree reddens for. An allocation keeping a single array answers correctly
/// and only hands out fewer registers, which no count of instructions and no
/// registry row can see, and the run that would see it needs an evaluator
/// that steps a floating instruction. `polytime-backend-interpret` steps
/// none.
fn bank_of(ty: types::Type) -> Option<Bank> {
    match ty {
        types::I8 | types::I16 | types::I32 | types::I64 => Some(Bank::Integer),
        types::F32 | types::F64 => Some(Bank::Float),
        _ => None,
    }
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
    let entered = match function.layout.entry_block() {
        Some(entry) => function.dfg.block_params(entry).len(),
        None => 0,
    };
    let reserved = call_width(function).max(entered);
    let mut taken = [None; REGISTERS];
    let mut floating = [None; REGISTERS];
    let mut assignment = BTreeMap::new();
    for (value, range) in ordered {
        let Some(bank) = bank_of(function.dfg.value_type(value)) else {
            bail!(
                Unsupported,
                "a value carries a type PolyASM has no register for"
            )
        };
        let file = match bank {
            Bank::Float => &mut floating,
            _ => &mut taken,
        };
        let mut chosen = None;
        for (register, held) in
            file.iter_mut().enumerate().take(REGISTERS - scratch)
        {
            if register == usize::from(options.result_register)
                || register < reserved
            {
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

    /// Settles every parallel move an edge or an answer asks for.
    ///
    /// A pair carries the file it moves in, because a float register three and
    /// an integer register three are two registers and a cycle between them is
    /// no cycle at all. The two files are settled one after the other so that
    /// the cycle search compares numbers that name the same thing.
    fn moves(&mut self, pairs: &[(u8, u8, Bank)]) -> Result<()> {
        for bank in [Bank::Integer, Bank::Float] {
            let selected: Vec<(u8, u8)> = pairs
                .iter()
                .copied()
                .filter(|(destination, source, held)| {
                    *held == bank && destination != source
                })
                .map(|(destination, source, _)| (destination, source))
                .collect();
            self.moves_within(&selected, bank)?;
        }
        Ok(())
    }

    /// Settles the parallel moves of one file.
    fn moves_within(&mut self, pairs: &[(u8, u8)], bank: Bank) -> Result<()> {
        let spelling = match bank {
            Bank::Float => Opcode::Fmov,
            _ => Opcode::Xmov,
        };
        let mut pending: Vec<(u8, u8)> = pairs.to_vec();
        while !pending.is_empty() {
            let ready = pending.iter().position(|(destination, _)| {
                !pending.iter().any(|(_, source)| source == destination)
            });
            match ready {
                Some(index) => {
                    let (destination, source) = pending.remove(index);
                    self.push(spelling, vec![destination, source])
                }
                None => {
                    if self.options.scratch_registers == 0 {
                        bail!(
                            OutOfMemory,
                            "a cycle of edge moves wants a scratch register"
                        )
                    }
                    let scratch = self.scratch(0);
                    // Only the source is read here: breaking the cycle means
                    // parking that source in the scratch register and pointing
                    // every move that read it at the scratch instead. The
                    // destination of this first move is written by the pass
                    // below, which walks `pending` again, so naming it here
                    // and discarding it said nothing.
                    let Some((_destination, source)) =
                        pending.first().copied()
                    else {
                        bail!(InvalidData, "a cycle of edge moves is empty")
                    };
                    self.push(spelling, vec![scratch, source]);
                    for entry in pending.iter_mut() {
                        if entry.1 == source {
                            entry.1 = scratch;
                        }
                    }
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
                    let Some(bank) =
                        bank_of(self.function.dfg.value_type(*parameter))
                    else {
                        bail!(
                            Unsupported,
                            "an edge carries a type PolyASM has no file for"
                        )
                    };
                    pairs.push((into, from, bank))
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

    /// Answers the floating comparison one condition becomes, and whether the
    /// operands are handed over in the other order.
    ///
    /// PolyASM spells the four Wasm comparisons and no more, so a greater-than
    /// is a less-than with its operands swapped, which is the same answer for
    /// every pair including the ones holding a NaN: both orderings answer
    /// false there.
    ///
    /// What is refused is every condition naming ordering itself. `ordered`
    /// and `unordered` ask whether a NaN is present rather than how two
    /// numbers compare, and the ordered-or-unordered pairings of the other
    /// four differ from them only when one is a NaN. PolyASM spells none of
    /// those. Expanding one is a second comparison and a combination, which
    /// is a lowering this crate has yet to write, and the format carries
    /// every step such a lowering would be written from.
    fn float_compare(
        &mut self,
        condition: FloatCC,
        wide: bool,
    ) -> Result<(Opcode, bool)> {
        let (narrow, broad, swap) = match condition {
            FloatCC::Equal => (Opcode::Feq32, Opcode::Feq64, false),
            FloatCC::NotEqual => (Opcode::Fneq32, Opcode::Fneq64, false),
            FloatCC::LessThan => (Opcode::Flt32, Opcode::Flt64, false),
            FloatCC::GreaterThan => (Opcode::Flt32, Opcode::Flt64, true),
            FloatCC::LessThanOrEqual => {
                (Opcode::Flteq32, Opcode::Flteq64, false)
            }
            FloatCC::GreaterThanOrEqual => {
                (Opcode::Flteq32, Opcode::Flteq64, true)
            }
            _ => bail!(
                Unsupported,
                "a floating comparison has no PolyASM spelling"
            ),
        };
        Ok((if wide { broad } else { narrow }, swap))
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

    /// Selects one two-operand step, in the width and the file its type names.
    ///
    /// The width comes from the type, and sixty-four is one answer among
    /// them. A value Cranelift types `i32` arrives through `ireduce`, which
    /// is a move that keeps whatever stands above bit thirty-one, so a
    /// sixty-four bit shift of it answers the bits of a value the type never
    /// names. The thirty-two bit spelling reads thirty-two bits and means
    /// what the type says.
    ///
    /// `i8` and `i16` are refused for the shifts alone, and admitted for
    /// everything else: an addition, a multiplication or a bitwise step
    /// answers the same low byte whatever sits above it, while a right shift
    /// moves those bits down into the answer. PolyASM spells no eight or
    /// sixteen bit shift, so the narrowing that would make one correct is a
    /// step this crate has yet to write.
    fn binary(
        &mut self,
        opcode: ClifOpcode,
        ty: types::Type,
        destination: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let wide = ty == types::I64;
        let narrow = ty == types::I8 || ty == types::I16;
        let lowered = match opcode {
            ClifOpcode::Iadd if wide => Opcode::Xadd64,
            ClifOpcode::Iadd => Opcode::Xadd32,
            ClifOpcode::Isub if wide => Opcode::Xsub64,
            ClifOpcode::Isub => Opcode::Xsub32,
            ClifOpcode::Imul if wide => Opcode::XMul64,
            ClifOpcode::Imul => Opcode::XMul32,
            ClifOpcode::Band if wide => Opcode::XBand64,
            ClifOpcode::Band => Opcode::XBand32,
            ClifOpcode::Bor if wide => Opcode::XBor64,
            ClifOpcode::Bor => Opcode::XBor32,
            ClifOpcode::Bxor if wide => Opcode::XBxor64,
            ClifOpcode::Bxor => Opcode::XBxor32,
            ClifOpcode::Ishl if wide => Opcode::Xshl64,
            ClifOpcode::Ishl if narrow => bail!(
                Unsupported,
                "PolyASM spells no shift narrower than thirty-two bits"
            ),
            ClifOpcode::Ishl => Opcode::Xshl32,
            ClifOpcode::Ushr if wide => Opcode::Xshr64U,
            ClifOpcode::Ushr if narrow => bail!(
                Unsupported,
                "PolyASM spells no shift narrower than thirty-two bits"
            ),
            ClifOpcode::Ushr => Opcode::Xshr32U,
            ClifOpcode::Sshr if wide => Opcode::Xshr64S,
            ClifOpcode::Sshr if narrow => bail!(
                Unsupported,
                "PolyASM spells no shift narrower than thirty-two bits"
            ),
            ClifOpcode::Sshr => Opcode::Xshr32S,
            ClifOpcode::Fadd if ty == types::F32 => Opcode::Fadd32,
            ClifOpcode::Fadd if ty == types::F64 => Opcode::Fadd64,
            ClifOpcode::Fsub if ty == types::F32 => Opcode::Fsub32,
            ClifOpcode::Fsub if ty == types::F64 => Opcode::Fsub64,
            ClifOpcode::Fmul if ty == types::F32 => Opcode::Fmul32,
            ClifOpcode::Fmul if ty == types::F64 => Opcode::Fmul64,
            ClifOpcode::Fdiv if ty == types::F32 => Opcode::Fdiv32,
            ClifOpcode::Fdiv if ty == types::F64 => Opcode::Fdiv64,
            _ => bail!(
                Unsupported,
                "a binary instruction has no PolyASM spelling"
            ),
        };
        let operands = packed(destination, left, right).to_vec();
        self.push(lowered, operands);
        Ok(())
    }

    /// Answers the access one directive and one width becomes.
    ///
    /// A float load and a float store name the floating file, so the type of
    /// what is read or written decides the spelling and not only its width.
    fn access(
        &mut self,
        opcode: ClifOpcode,
        wide: bool,
        bank: Bank,
    ) -> Result<Opcode> {
        match (opcode, bank, wide) {
            (ClifOpcode::Load, Bank::Float, true) => Ok(Opcode::Fload64LeO32),
            (ClifOpcode::Load, Bank::Float, false) => Ok(Opcode::Fload32LeO32),
            (ClifOpcode::Store, Bank::Float, true) => Ok(Opcode::Fstore64LeO32),
            (ClifOpcode::Store, Bank::Float, false) => {
                Ok(Opcode::Fstore32LeO32)
            }
            _ => self.integer_access(opcode, wide),
        }
    }

    /// Answers the integer access one directive and one width becomes.
    fn integer_access(
        &mut self,
        opcode: ClifOpcode,
        wide: bool,
    ) -> Result<Opcode> {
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

    /// Selects one one-operand step, which is every step naming two registers.
    ///
    /// A conversion reads both types and never one: a widening and a
    /// narrowing between the same pair of files are two different
    /// instructions, and the operand's type alone names neither. The answer's
    /// type is therefore a parameter rather than something derived here.
    ///
    /// Every spelling below names two registers, which is what lets one
    /// `push` serve a sign extension, a rounding and a file crossing alike.
    fn extend(
        &mut self,
        opcode: ClifOpcode,
        source: types::Type,
        answer: types::Type,
        destination: u8,
        from: u8,
    ) -> Result<()> {
        let lowered = match (opcode, source, answer) {
            (ClifOpcode::Uextend, types::I8, _) => Opcode::Zext8,
            (ClifOpcode::Uextend, types::I16, _) => Opcode::Zext16,
            (ClifOpcode::Uextend, types::I32, _) => Opcode::Zext32,
            (ClifOpcode::Sextend, types::I8, _) => Opcode::Sext8,
            (ClifOpcode::Sextend, types::I16, _) => Opcode::Sext16,
            (ClifOpcode::Sextend, types::I32, _) => Opcode::Sext32,
            (ClifOpcode::Ireduce, _, _) => Opcode::Xmov,
            (ClifOpcode::Fpromote, _, _) => Opcode::F64FromF32,
            (ClifOpcode::Fdemote, _, _) => Opcode::F32FromF64,
            (ClifOpcode::Fneg, _, types::F32) => Opcode::Fneg32,
            (ClifOpcode::Fneg, _, types::F64) => Opcode::Fneg64,
            (ClifOpcode::Fabs, _, types::F32) => Opcode::Fabs32,
            (ClifOpcode::Fabs, _, types::F64) => Opcode::Fabs64,
            (ClifOpcode::Sqrt, _, types::F32) => Opcode::Fsqrt32,
            (ClifOpcode::Sqrt, _, types::F64) => Opcode::Fsqrt64,
            (ClifOpcode::Ceil, _, types::F32) => Opcode::Fceil32,
            (ClifOpcode::Ceil, _, types::F64) => Opcode::Fceil64,
            (ClifOpcode::Floor, _, types::F32) => Opcode::Ffloor32,
            (ClifOpcode::Floor, _, types::F64) => Opcode::Ffloor64,
            (ClifOpcode::Trunc, _, types::F32) => Opcode::Ftrunc32,
            (ClifOpcode::Trunc, _, types::F64) => Opcode::Ftrunc64,
            (ClifOpcode::Nearest, _, types::F32) => Opcode::Fnearest32,
            (ClifOpcode::Nearest, _, types::F64) => Opcode::Fnearest64,
            (ClifOpcode::FcvtFromSint, types::I32, types::F32) => {
                Opcode::F32FromX32S
            }
            (ClifOpcode::FcvtFromSint, types::I64, types::F32) => {
                Opcode::F32FromX64S
            }
            (ClifOpcode::FcvtFromSint, types::I32, types::F64) => {
                Opcode::F64FromX32S
            }
            (ClifOpcode::FcvtFromSint, types::I64, types::F64) => {
                Opcode::F64FromX64S
            }
            (ClifOpcode::FcvtFromUint, types::I32, types::F32) => {
                Opcode::F32FromX32U
            }
            (ClifOpcode::FcvtFromUint, types::I64, types::F32) => {
                Opcode::F32FromX64U
            }
            (ClifOpcode::FcvtFromUint, types::I32, types::F64) => {
                Opcode::F64FromX32U
            }
            (ClifOpcode::FcvtFromUint, types::I64, types::F64) => {
                Opcode::F64FromX64U
            }
            (ClifOpcode::FcvtToSintSat, types::F32, types::I32) => {
                Opcode::X32FromF32SSat
            }
            (ClifOpcode::FcvtToSintSat, types::F64, types::I32) => {
                Opcode::X32FromF64SSat
            }
            (ClifOpcode::FcvtToSintSat, types::F32, types::I64) => {
                Opcode::X64FromF32SSat
            }
            (ClifOpcode::FcvtToSintSat, types::F64, types::I64) => {
                Opcode::X64FromF64SSat
            }
            (ClifOpcode::FcvtToUintSat, types::F32, types::I32) => {
                Opcode::X32FromF32USat
            }
            (ClifOpcode::FcvtToUintSat, types::F64, types::I32) => {
                Opcode::X32FromF64USat
            }
            (ClifOpcode::FcvtToUintSat, types::F32, types::I64) => {
                Opcode::X64FromF32USat
            }
            (ClifOpcode::FcvtToUintSat, types::F64, types::I64) => {
                Opcode::X64FromF64USat
            }
            (ClifOpcode::FcvtToSint, types::F32, types::I32) => {
                Opcode::X32FromF32S
            }
            (ClifOpcode::FcvtToSint, types::F64, types::I32) => {
                Opcode::X32FromF64S
            }
            (ClifOpcode::FcvtToSint, types::F32, types::I64) => {
                Opcode::X64FromF32S
            }
            (ClifOpcode::FcvtToSint, types::F64, types::I64) => {
                Opcode::X64FromF64S
            }
            (ClifOpcode::FcvtToUint, types::F32, types::I32) => {
                Opcode::X32FromF32U
            }
            (ClifOpcode::FcvtToUint, types::F64, types::I32) => {
                Opcode::X32FromF64U
            }
            (ClifOpcode::FcvtToUint, types::F32, types::I64) => {
                Opcode::X64FromF32U
            }
            (ClifOpcode::FcvtToUint, types::F64, types::I64) => {
                Opcode::X64FromF64U
            }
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
            InstructionData::UnaryIeee32 { imm, .. } => {
                let destination = self.register(answered()?)?;
                let mut operands = vec![destination];
                operands.extend_from_slice(&imm.bits().to_le_bytes());
                self.push(Opcode::FConst32, operands);
                Ok(())
            }
            InstructionData::UnaryIeee64 { imm, .. } => {
                let destination = self.register(answered()?)?;
                let mut operands = vec![destination];
                operands.extend_from_slice(&imm.bits().to_le_bytes());
                self.push(Opcode::FConst64, operands);
                Ok(())
            }
            InstructionData::FloatCompare { args, cond, .. } => {
                let destination = self.register(answered()?)?;
                let [first, second] = args;
                let wide = self.function.dfg.value_type(first) == types::F64;
                let (opcode, swap) = self.float_compare(cond, wide)?;
                let (left_value, right_value) = if swap {
                    (second, first)
                } else {
                    (first, second)
                };
                let left = self.register(left_value)?;
                let right = self.register(right_value)?;
                self.push(opcode, vec![destination, left, right]);
                Ok(())
            }
            InstructionData::Unary { opcode, arg } => {
                let result = answered()?;
                let destination = self.register(result)?;
                let from = self.register(arg)?;
                let source = self.function.dfg.value_type(arg);
                let answer = self.function.dfg.value_type(result);
                self.extend(opcode, source, answer, destination, from)
            }
            InstructionData::Binary { opcode, args } => {
                let destination = self.register(answered()?)?;
                let [left_value, right_value] = args;
                let ty = self.function.dfg.value_type(left_value);
                let left = self.register(left_value)?;
                let right = self.register(right_value)?;
                self.binary(opcode, ty, destination, left, right)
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
                let ty = self.function.dfg.value_type(arg);
                self.binary(opcode, ty, destination, left, scratch)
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
                let held = self.function.dfg.value_type(answer);
                let wide = held == types::I64 || held == types::F64;
                let Some(bank) = bank_of(held) else {
                    bail!(
                        Unsupported,
                        "a load answers a type PolyASM has no file for"
                    )
                };
                let lowered = self.access(opcode, wide, bank)?;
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
                let held = self.function.dfg.value_type(source_value);
                let wide = held == types::I64 || held == types::F64;
                let Some(bank) = bank_of(held) else {
                    bail!(
                        Unsupported,
                        "a store carries a type PolyASM has no file for"
                    )
                };
                let lowered = self.access(opcode, wide, bank)?;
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
                let spelling = match arguments.len() {
                    1 => Opcode::Call1,
                    2 => Opcode::Call2,
                    3 => Opcode::Call3,
                    _ => bail!(
                        Unsupported,
                        "a call carries an arity PolyASM has no spelling for"
                    ),
                };
                let mut pairs = Vec::with_capacity(arguments.len());
                let mut operands = Vec::with_capacity(arguments.len());
                for (index, value) in arguments.iter().enumerate() {
                    let Some(into) = u8::try_from_usize(index) else {
                        bail!(
                            InvalidData,
                            "a call names an argument past a register number"
                        )
                    };
                    match bank_of(self.function.dfg.value_type(*value)) {
                        Some(Bank::Integer) => {}
                        _ => bail!(
                            Unsupported,
                            "a call names an argument outside the integer file"
                        ),
                    }
                    pairs.push((into, self.register(*value)?, Bank::Integer));
                    operands.push(into);
                }
                self.moves(&pairs)?;
                let field = operands.len();
                operands.extend_from_slice(&0_i32.to_le_bytes());
                self.push_call(spelling, operands, record, field);
                if let Some(result) = results.first() {
                    let answer = self.options.result_register;
                    let destination = self.register(*result)?;
                    let Some(bank) =
                        bank_of(self.function.dfg.value_type(*result))
                    else {
                        bail!(
                            Unsupported,
                            "a call answers a type PolyASM has no file for"
                        )
                    };
                    self.moves(&[(destination, answer, bank)])?;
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
                    let Some(bank) =
                        bank_of(self.function.dfg.value_type(*value))
                    else {
                        bail!(
                            Unsupported,
                            "a record answers a type PolyASM has no file for"
                        )
                    };
                    self.moves(&[(answer, source, bank)])?;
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

    if let Some(entry) = function.layout.entry_block() {
        let parameters = function.dfg.block_params(entry);
        let mut homed = Vec::with_capacity(parameters.len());
        for (index, parameter) in parameters.iter().enumerate() {
            let from = match index {
                0 => options.result_register,
                _ => match u8::try_from_usize(index) {
                    Some(register) => register,
                    None => bail!(
                        InvalidData,
                        "a record takes an argument past a register number"
                    ),
                },
            };
            let Some(bank) = bank_of(function.dfg.value_type(*parameter))
            else {
                bail!(
                    Unsupported,
                    "a record takes a type PolyASM has no file for"
                )
            };
            homed.push((emitter.register(*parameter)?, from, bank));
        }
        emitter.moves(&homed)?;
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
