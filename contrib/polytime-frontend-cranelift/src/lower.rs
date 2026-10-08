//! Turning optimized Cranelift IR into PolyASM instruction records.
//!
//! Nothing here decides what to keep. The mid-end decides that, so this
//! module places what survives into registers and frames it. Two consequences
//! are what the tests read: a record takes no frame, because every local
//! arrives here as an SSA value; and a call stays one instruction, because a
//! record-to-record reference is a relocated target, resolved without
//! materializing an address into a register and jumping through it.

use ::alloc::{collections::BTreeMap, vec::Vec};
use ::cranelift_codegen::ir::{
    Block, ExternalName, Function, InstructionData, LibCall,
    Opcode as ClifOpcode, Value, ValueDef,
    condcodes::{FloatCC, IntCC},
    types,
};
use ::polyasm_format::executable::{InstructionRecord, Opcode, Relocation};
use ::polyasm_format::{
    bank::{Bank, FloatFile, IntegerFile},
    operands::{self, OpCode},
    register::{Banked, Register},
};
use ::polytime_core::Result;
use ::polytime_machine_polyasm::{Body, PacketRow};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

pub use crate::consts::polysrc::{
    OPCODE_ADVANCE, OPERAND_OFFSET, REGISTER_LIMIT,
};
use crate::{build::record_of, options::Options};

macro_rules! integer_access {
    (body: $body:expr, address: $address:expr,
        value: $value:expr, base: $base:expr, displacement: $displacement:expr,
        narrow: $narrow:ident, wide: $wide:ident) => {
        match $address {
            types::I32 => ::polytime_core::machine::Emitter::emit(
                &mut $body,
                &OpCode::$narrow(operands::$narrow {
                    value: $value,
                    base: $base,
                    displacement: $displacement,
                }),
            ),
            types::I64 => ::polytime_core::machine::Emitter::emit(
                &mut $body,
                &OpCode::$wide(operands::$wide {
                    value: $value,
                    base: $base,
                    displacement: $displacement,
                }),
            ),
            _ => bail!(Unsupported, "an integer address must be i32 or i64"),
        }
    };
}

/// Answers a wire-format stop in the failure vocabulary every crate here
/// shares, so the vocabulary stays one.
pub fn wire<T>(answer: ::polyasm_format::result::Result<T>) -> Result<T> {
    match answer {
        Ok(value) => Ok(value),
        Err(_) => {
            bail!(InvalidData, "the PolyASM wire format stops at a record")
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

/// The one dedicated PolyASM operation a fixed Cranelift symbol names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum DedicatedCallee {
    EpipeRunHost,
    PacketDataRange,
    RuntimeWorkRead,
    RuntimeWorkAbort,
    RuntimeWorkWake,
    RuntimeWorkWakeCurrent,
}

struct CalleeName<'a> {
    function: &'a Function,
    name: &'a ExternalName,
    options: &'a Options,
}

struct CallWidth<'a> {
    function: &'a Function,
    options: &'a Options,
}

/// Resolves only fixed symbols that own a dedicated PolyASM opcode.
///
/// A dedicated operation is neither a record nor a raw host syscall.  Its
/// external name disappears at selection and its typed operands remain in the
/// instruction stream, leaving no relocation or untyped syscall byte behind.
#[inline]
fn dedicated_callee(callee: CalleeName<'_>) -> Option<DedicatedCallee> {
    let name = match callee.name {
        ExternalName::TestCase(name) => name.raw(),
        ExternalName::User(reference) => {
            let reference =
                callee.function.params.user_named_funcs().get(*reference)?;
            callee
                .options
                .symbols
                .iter()
                .find(|symbol| &symbol.reference == reference)?
                .name
                .as_bytes()
        }
        _ => return None,
    };
    let name = ::core::str::from_utf8(name).ok()?;
    let opcode = match ::polyasm_format::library::instruction(name) {
        Some((opcode, None)) => opcode,
        _ => ::polyasm_format::syscall::dedicated_by_name(name)?,
    };
    match opcode {
        Opcode::EpipeRunHost => Some(DedicatedCallee::EpipeRunHost),
        Opcode::PacketDataRange => Some(DedicatedCallee::PacketDataRange),
        Opcode::RuntimeWorkRead => Some(DedicatedCallee::RuntimeWorkRead),
        Opcode::RuntimeWorkAbort => Some(DedicatedCallee::RuntimeWorkAbort),
        Opcode::RuntimeWorkWake => Some(DedicatedCallee::RuntimeWorkWake),
        Opcode::RuntimeWorkWakeCurrent => {
            Some(DedicatedCallee::RuntimeWorkWakeCurrent)
        }
        _ => None,
    }
}

/// Answers where every value lives and which spans are loops.
///
/// The instruction map is read by the handle `layout` hands out for the same
/// function, so the read is total: an `Inst` is a name the data-flow graph
/// minted, apart from any offset this pass computed. `cranelift-codegen`
/// exposes its instruction map through `Index` alone, so the handle's origin
/// stands in for a fallible read.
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
fn call_width(input: CallWidth<'_>) -> usize {
    let CallWidth { function, options } = input;
    let mut widest = 0;
    for block in function.layout.blocks() {
        for instruction in function.layout.block_insts(block) {
            if let InstructionData::Call { args, func_ref, .. } =
                function.dfg.insts[instruction]
            {
                if function.dfg.ext_funcs.get(func_ref).is_some_and(
                    |external| {
                        matches!(
                            external.name,
                            ExternalName::LibCall(
                                LibCall::Memcpy
                                    | LibCall::Memmove
                                    | LibCall::Memset
                                    | LibCall::Memcmp
                            )
                        ) || dedicated_callee(CalleeName {
                            function,
                            name: &external.name,
                            options,
                        })
                        .is_some()
                    },
                ) {
                    continue;
                }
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
/// allocation below walks two arrays and a float and an integer hold the
/// same number each in its own file.
///
/// A vector or a wide integer answers nothing. PolyASM carries a vector file,
/// so a vector is a lowering this crate has yet to write rather than a shape
/// the format lacks; the stop that reads this stands at the allocation, where
/// the value that asked is nameable.
///
/// That the two files are two is the one claim in this module the checks of
/// this tree stay silent about. An allocation keeping a single array answers
/// correctly and hands out fewer registers, which no count of instructions
/// and no registry row sees, and the run that sees it needs an evaluator that
/// steps a floating instruction; `polytime-backend-interpret` steps none.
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
) -> Result<BTreeMap<Value, Register>> {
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
    let result_register = options.result_register;
    let reserved = call_width(CallWidth { function, options }).max(entered);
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
            if Register::EVERY.get(register).copied() == Some(result_register)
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
                chosen = Register::EVERY.get(register).copied();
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
    assignment: BTreeMap<Value, Register>,
    body: Body,
    function: &'a Function,
    options: &'a Options,
}

impl<'a, const REGISTERS: usize> Emitter<'a, REGISTERS> {
    #[inline]
    fn scratch(&self, index: usize) -> Result<Register> {
        let Some(at) = REGISTERS.checked_sub(index.saturating_add(1)) else {
            bail!(InvalidData, "a scratch register is outside the file")
        };
        match Register::EVERY.get(at).copied() {
            Some(register) => Ok(register),
            None => {
                bail!(InvalidData, "a scratch register is outside the file")
            }
        }
    }

    #[inline]
    fn register(&self, value: Value) -> Result<Register> {
        match self.assignment.get(&value) {
            Some(register) => Ok(*register),
            None => bail!(InvalidData, "a value reached emission unallocated"),
        }
    }

    fn float_access(
        &mut self,
        load: bool,
        wide: bool,
        address: Value,
        value: Register,
        displacement: i32,
    ) -> Result<()> {
        let base = Banked {
            register: self.register(address)?,
            file: IntegerFile,
        };
        let value = Banked {
            register: value,
            file: FloatFile,
        };
        match self.function.dfg.value_type(address) {
            types::I32 => {
                let access = match (load, wide) {
                    (true, true) => {
                        OpCode::Fload64LeO32(operands::Fload64LeO32 {
                            value,
                            base,
                            displacement,
                        })
                    }
                    (true, false) => {
                        OpCode::Fload32LeO32(operands::Fload32LeO32 {
                            value,
                            base,
                            displacement,
                        })
                    }
                    (false, true) => {
                        OpCode::Fstore64LeO32(operands::Fstore64LeO32 {
                            value,
                            base,
                            displacement,
                        })
                    }
                    (false, false) => {
                        OpCode::Fstore32LeO32(operands::Fstore32LeO32 {
                            value,
                            base,
                            displacement,
                        })
                    }
                };
                ::polytime_core::machine::Emitter::emit(&mut self.body, &access)
            }
            types::I64 => {
                let access = match (load, wide) {
                    (true, true) => {
                        OpCode::Fload64LeO64(operands::Fload64LeO64 {
                            value,
                            base,
                            displacement,
                        })
                    }
                    (true, false) => {
                        OpCode::Fload32LeO64(operands::Fload32LeO64 {
                            value,
                            base,
                            displacement,
                        })
                    }
                    (false, true) => {
                        OpCode::Fstore64LeO64(operands::Fstore64LeO64 {
                            value,
                            base,
                            displacement,
                        })
                    }
                    (false, false) => {
                        OpCode::Fstore32LeO64(operands::Fstore32LeO64 {
                            value,
                            base,
                            displacement,
                        })
                    }
                };
                ::polytime_core::machine::Emitter::emit(&mut self.body, &access)
            }
            _ => bail!(Unsupported, "a floating address must be i32 or i64"),
        }
    }

    fn constant(&mut self, register: Register, value: i64) -> Result<()> {
        match value {
            0 => ::polytime_core::machine::Emitter::emit(
                &mut self.body,
                &OpCode::Xzero(operands::Xzero {
                    into: Banked {
                        register,
                        file: IntegerFile,
                    },
                }),
            ),
            1 => ::polytime_core::machine::Emitter::emit(
                &mut self.body,
                &OpCode::Xone(operands::Xone {
                    into: Banked {
                        register,
                        file: IntegerFile,
                    },
                }),
            ),
            _ => ::polytime_core::machine::Emitter::emit(
                &mut self.body,
                &OpCode::Xconst64(operands::Xconst64 {
                    into: Banked {
                        register,
                        file: IntegerFile,
                    },
                    immediate: value,
                }),
            ),
        }
    }

    /// Settles every parallel move an edge or an answer asks for.
    ///
    /// A pair carries the file it moves in, because a float register three and
    /// an integer register three are two registers and a cycle between them is
    /// no cycle at all. The two files are settled one after the other so that
    /// the cycle search compares numbers that name the same thing.
    fn moves(&mut self, pairs: &[(Register, Register, Bank)]) -> Result<()> {
        for bank in [Bank::Integer, Bank::Float] {
            let selected: Vec<(Register, Register)> = pairs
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
    fn moves_within(
        &mut self,
        pairs: &[(Register, Register)],
        bank: Bank,
    ) -> Result<()> {
        let mut pending: Vec<(Register, Register)> = pairs.to_vec();
        while !pending.is_empty() {
            let ready = pending.iter().position(|(destination, _)| {
                !pending.iter().any(|(_, source)| source == destination)
            });
            match ready {
                Some(index) => {
                    let (destination, source) = pending.remove(index);
                    match bank {
                        Bank::Float => {
                            ::polytime_core::machine::Emitter::emit(
                                &mut self.body,
                                &OpCode::Fmov(operands::Fmov {
                                    into: Banked {
                                        register: destination,
                                        file: FloatFile,
                                    },
                                    from: Banked {
                                        register: source,
                                        file: FloatFile,
                                    },
                                }),
                            )?;
                        }
                        _ => {
                            ::polytime_core::machine::Emitter::emit(
                                &mut self.body,
                                &OpCode::Xmov(operands::Xmov {
                                    into: Banked {
                                        register: destination,
                                        file: IntegerFile,
                                    },
                                    from: Banked {
                                        register: source,
                                        file: IntegerFile,
                                    },
                                }),
                            )?;
                        }
                    }
                }
                None => {
                    if self.options.scratch_registers == 0 {
                        bail!(
                            OutOfMemory,
                            "a cycle of edge moves wants a scratch register"
                        )
                    }
                    let scratch = self.scratch(0)?;
                    // Only the source is read here: breaking the cycle parks
                    // that source in the scratch register and points every
                    // move reading it at the scratch. The pass below walks
                    // `pending` again and writes the destination of this first
                    // move, so a binding for it here carries nothing.
                    let Some((_destination, source)) = pending.first().copied()
                    else {
                        bail!(InvalidData, "a cycle of edge moves is empty")
                    };
                    match bank {
                        Bank::Float => {
                            ::polytime_core::machine::Emitter::emit(
                                &mut self.body,
                                &OpCode::Fmov(operands::Fmov {
                                    into: Banked {
                                        register: scratch,
                                        file: FloatFile,
                                    },
                                    from: Banked {
                                        register: source,
                                        file: FloatFile,
                                    },
                                }),
                            )?;
                        }
                        _ => {
                            ::polytime_core::machine::Emitter::emit(
                                &mut self.body,
                                &OpCode::Xmov(operands::Xmov {
                                    into: Banked {
                                        register: scratch,
                                        file: IntegerFile,
                                    },
                                    from: Banked {
                                        register: source,
                                        file: IntegerFile,
                                    },
                                }),
                            )?;
                        }
                    }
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
    ) -> Result<u32> {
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
        Ok(destination.as_u32())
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
                self.constant(destination, imm.bits())
            }
            InstructionData::UnaryIeee32 { imm, .. } => {
                let destination = self.register(answered()?)?;
                ::polytime_core::machine::Emitter::emit(
                    &mut self.body,
                    &OpCode::FConst32(operands::FConst32 {
                        into: Banked {
                            register: destination,
                            file: FloatFile,
                        },
                        value: imm.bits(),
                    }),
                )
            }
            InstructionData::UnaryIeee64 { imm, .. } => {
                let destination = self.register(answered()?)?;
                ::polytime_core::machine::Emitter::emit(
                    &mut self.body,
                    &OpCode::FConst64(operands::FConst64 {
                        into: Banked {
                            register: destination,
                            file: FloatFile,
                        },
                        immediate: imm.bits().cast_signed(),
                    }),
                )
            }
            InstructionData::FloatCompare { args, cond, .. } => {
                let destination = self.register(answered()?)?;
                let [first, second] = args;
                let left = self.register(first)?;
                let right = self.register(second)?;
                let into = Banked {
                    register: destination,
                    file: IntegerFile,
                };
                let lhs = Banked {
                    register: left,
                    file: FloatFile,
                };
                let rhs = Banked {
                    register: right,
                    file: FloatFile,
                };
                let wide = self.function.dfg.value_type(first) == types::F64;
                match (cond, wide) {
                    (FloatCC::Equal, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Feq32(operands::Feq32 { into, lhs, rhs }),
                        )
                    }
                    (FloatCC::Equal, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Feq64(operands::Feq64 { into, lhs, rhs }),
                        )
                    }
                    (FloatCC::NotEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fneq32(operands::Fneq32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (FloatCC::NotEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fneq64(operands::Fneq64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (FloatCC::LessThan, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Flt32(operands::Flt32 { into, lhs, rhs }),
                        )
                    }
                    (FloatCC::LessThan, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Flt64(operands::Flt64 { into, lhs, rhs }),
                        )
                    }
                    (FloatCC::GreaterThan, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Flt32(operands::Flt32 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (FloatCC::GreaterThan, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Flt64(operands::Flt64 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (FloatCC::LessThanOrEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Flteq32(operands::Flteq32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (FloatCC::LessThanOrEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Flteq64(operands::Flteq64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (FloatCC::GreaterThanOrEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Flteq32(operands::Flteq32 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (FloatCC::GreaterThanOrEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Flteq64(operands::Flteq64 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    _ => bail!(
                        Unsupported,
                        "a floating comparison has no PolyASM spelling"
                    ),
                }
            }
            InstructionData::Unary { opcode, arg } => {
                let result = answered()?;
                let destination = self.register(result)?;
                let from = self.register(arg)?;
                let source = self.function.dfg.value_type(arg);
                let answer = self.function.dfg.value_type(result);
                let integer_into = Banked {
                    register: destination,
                    file: IntegerFile,
                };
                let integer_from = Banked {
                    register: from,
                    file: IntegerFile,
                };
                let float_into = Banked {
                    register: destination,
                    file: FloatFile,
                };
                let float_from = Banked {
                    register: from,
                    file: FloatFile,
                };
                match (opcode, source, answer) {
                    (ClifOpcode::Bswap, types::I16, types::I16) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Bswap16(operands::Bswap16 {
                                into: integer_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::Bswap, types::I32, types::I32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Bswap32(operands::Bswap32 {
                                into: integer_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::Bswap, types::I64, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Bswap64(operands::Bswap64 {
                                into: integer_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::Uextend, types::I8, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Zext8(operands::Zext8 {
                                into: integer_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::Uextend, types::I16, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Zext16(operands::Zext16 {
                                into: integer_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::Uextend, types::I32, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Zext32(operands::Zext32 {
                                into: integer_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::Sextend, types::I8, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Sext8(operands::Sext8 {
                                into: integer_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::Sextend, types::I16, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Sext16(operands::Sext16 {
                                into: integer_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::Sextend, types::I32, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Sext32(operands::Sext32 {
                                into: integer_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::Ireduce, _, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xmov(operands::Xmov {
                                into: integer_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::Fpromote, _, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::F64FromF32(operands::F64FromF32 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Fdemote, _, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::F32FromF64(operands::F32FromF64 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Fneg, _, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fneg32(operands::Fneg32 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Fneg, _, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fneg64(operands::Fneg64 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Fabs, _, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fabs32(operands::Fabs32 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Fabs, _, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fabs64(operands::Fabs64 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Sqrt, _, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fsqrt32(operands::Fsqrt32 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Sqrt, _, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fsqrt64(operands::Fsqrt64 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Ceil, _, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fceil32(operands::Fceil32 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Ceil, _, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fceil64(operands::Fceil64 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Floor, _, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Ffloor32(operands::Ffloor32 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Floor, _, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Ffloor64(operands::Ffloor64 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Trunc, _, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Ftrunc32(operands::Ftrunc32 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Trunc, _, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Ftrunc64(operands::Ftrunc64 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Nearest, _, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fnearest32(operands::Fnearest32 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::Nearest, _, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fnearest64(operands::Fnearest64 {
                                into: float_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtFromSint, types::I32, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::F32FromX32S(operands::F32FromX32S {
                                into: float_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtFromSint, types::I64, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::F32FromX64S(operands::F32FromX64S {
                                into: float_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtFromSint, types::I32, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::F64FromX32S(operands::F64FromX32S {
                                into: float_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtFromSint, types::I64, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::F64FromX64S(operands::F64FromX64S {
                                into: float_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtFromUint, types::I32, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::F32FromX32U(operands::F32FromX32U {
                                into: float_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtFromUint, types::I64, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::F32FromX64U(operands::F32FromX64U {
                                into: float_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtFromUint, types::I32, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::F64FromX32U(operands::F64FromX32U {
                                into: float_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtFromUint, types::I64, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::F64FromX64U(operands::F64FromX64U {
                                into: float_into,
                                from: integer_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToSintSat, types::F32, types::I32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X32FromF32SSat(operands::X32FromF32SSat {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToSintSat, types::F64, types::I32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X32FromF64SSat(operands::X32FromF64SSat {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToSintSat, types::F32, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X64FromF32SSat(operands::X64FromF32SSat {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToSintSat, types::F64, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X64FromF64SSat(operands::X64FromF64SSat {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToUintSat, types::F32, types::I32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X32FromF32USat(operands::X32FromF32USat {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToUintSat, types::F64, types::I32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X32FromF64USat(operands::X32FromF64USat {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToUintSat, types::F32, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X64FromF32USat(operands::X64FromF32USat {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToUintSat, types::F64, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X64FromF64USat(operands::X64FromF64USat {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToSint, types::F32, types::I32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X32FromF32S(operands::X32FromF32S {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToSint, types::F64, types::I32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X32FromF64S(operands::X32FromF64S {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToSint, types::F32, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X64FromF32S(operands::X64FromF32S {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToSint, types::F64, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X64FromF64S(operands::X64FromF64S {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToUint, types::F32, types::I32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X32FromF32U(operands::X32FromF32U {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToUint, types::F64, types::I32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X32FromF64U(operands::X32FromF64U {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToUint, types::F32, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X64FromF32U(operands::X64FromF32U {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    (ClifOpcode::FcvtToUint, types::F64, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::X64FromF64U(operands::X64FromF64U {
                                into: integer_into,
                                from: float_from,
                            }),
                        )
                    }
                    _ => {
                        bail!(
                            Unsupported,
                            "an extension has no PolyASM spelling"
                        )
                    }
                }
            }
            InstructionData::Binary { opcode, args } => {
                let destination = self.register(answered()?)?;
                let [left_value, right_value] = args;
                let ty = self.function.dfg.value_type(left_value);
                let left = self.register(left_value)?;
                let right = self.register(right_value)?;
                let integer_into = Banked {
                    register: destination,
                    file: IntegerFile,
                };
                let integer_lhs = Banked {
                    register: left,
                    file: IntegerFile,
                };
                let integer_rhs = Banked {
                    register: right,
                    file: IntegerFile,
                };
                let float_into = Banked {
                    register: destination,
                    file: FloatFile,
                };
                let float_lhs = Banked {
                    register: left,
                    file: FloatFile,
                };
                let float_rhs = Banked {
                    register: right,
                    file: FloatFile,
                };
                match (opcode, ty) {
                    (ClifOpcode::Iadd, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xadd64(operands::Xadd64 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Iadd, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xadd32(operands::Xadd32 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Isub, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xsub64(operands::Xsub64 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Isub, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xsub32(operands::Xsub32 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Imul, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XMul64(operands::XMul64 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Imul, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XMul32(operands::XMul32 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Band, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBand64(operands::XBand64 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Band, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBand32(operands::XBand32 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Bor, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBor64(operands::XBor64 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Bor, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBor32(operands::XBor32 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Bxor, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBxor64(operands::XBxor64 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Bxor, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBxor32(operands::XBxor32 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Ishl, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshl64(operands::Xshl64 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Ishl, types::I8 | types::I16) => bail!(
                        Unsupported,
                        "PolyASM spells no shift narrower than thirty-two bits"
                    ),
                    (ClifOpcode::Ishl, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshl32(operands::Xshl32 {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Ushr, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshr64U(operands::Xshr64U {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Ushr, types::I8 | types::I16) => bail!(
                        Unsupported,
                        "PolyASM spells no shift narrower than thirty-two bits"
                    ),
                    (ClifOpcode::Ushr, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshr32U(operands::Xshr32U {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Sshr, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshr64S(operands::Xshr64S {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Sshr, types::I8 | types::I16) => bail!(
                        Unsupported,
                        "PolyASM spells no shift narrower than thirty-two bits"
                    ),
                    (ClifOpcode::Sshr, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshr32S(operands::Xshr32S {
                                into: integer_into,
                                lhs: integer_lhs,
                                rhs: integer_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Fadd, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fadd32(operands::Fadd32 {
                                into: float_into,
                                lhs: float_lhs,
                                rhs: float_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Fadd, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fadd64(operands::Fadd64 {
                                into: float_into,
                                lhs: float_lhs,
                                rhs: float_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Fsub, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fsub32(operands::Fsub32 {
                                into: float_into,
                                lhs: float_lhs,
                                rhs: float_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Fsub, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fsub64(operands::Fsub64 {
                                into: float_into,
                                lhs: float_lhs,
                                rhs: float_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Fmul, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fmul32(operands::Fmul32 {
                                into: float_into,
                                lhs: float_lhs,
                                rhs: float_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Fmul, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fmul64(operands::Fmul64 {
                                into: float_into,
                                lhs: float_lhs,
                                rhs: float_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Fdiv, types::F32) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fdiv32(operands::Fdiv32 {
                                into: float_into,
                                lhs: float_lhs,
                                rhs: float_rhs,
                            }),
                        )
                    }
                    (ClifOpcode::Fdiv, types::F64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Fdiv64(operands::Fdiv64 {
                                into: float_into,
                                lhs: float_lhs,
                                rhs: float_rhs,
                            }),
                        )
                    }
                    _ => bail!(
                        Unsupported,
                        "a binary instruction has no PolyASM spelling"
                    ),
                }
            }
            InstructionData::BinaryImm64 { opcode, arg, imm } => {
                let destination = self.register(answered()?)?;
                let left = self.register(arg)?;
                let scratch = self.scratch(1)?;
                self.constant(scratch, imm.bits())?;
                let into = Banked {
                    register: destination,
                    file: IntegerFile,
                };
                let lhs = Banked {
                    register: left,
                    file: IntegerFile,
                };
                let rhs = Banked {
                    register: scratch,
                    file: IntegerFile,
                };
                let ty = self.function.dfg.value_type(arg);
                match (opcode, ty) {
                    (ClifOpcode::IaddImm, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xadd64(operands::Xadd64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::IaddImm, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xadd32(operands::Xadd32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::ImulImm, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XMul64(operands::XMul64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::ImulImm, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XMul32(operands::XMul32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::BandImm, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBand64(operands::XBand64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::BandImm, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBand32(operands::XBand32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::BorImm, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBor64(operands::XBor64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::BorImm, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBor32(operands::XBor32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::BxorImm, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBxor64(operands::XBxor64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::BxorImm, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::XBxor32(operands::XBxor32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::IshlImm, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshl64(operands::Xshl64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::IshlImm, types::I8 | types::I16) => bail!(
                        Unsupported,
                        "PolyASM spells no shift narrower than thirty-two bits"
                    ),
                    (ClifOpcode::IshlImm, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshl32(operands::Xshl32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::UshrImm, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshr64U(operands::Xshr64U {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::UshrImm, types::I8 | types::I16) => bail!(
                        Unsupported,
                        "PolyASM spells no shift narrower than thirty-two bits"
                    ),
                    (ClifOpcode::UshrImm, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshr32U(operands::Xshr32U {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::SshrImm, types::I64) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshr64S(operands::Xshr64S {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (ClifOpcode::SshrImm, types::I8 | types::I16) => bail!(
                        Unsupported,
                        "PolyASM spells no shift narrower than thirty-two bits"
                    ),
                    (ClifOpcode::SshrImm, _) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xshr32S(operands::Xshr32S {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    _ => bail!(
                        Unsupported,
                        "a binary instruction has no PolyASM spelling"
                    ),
                }
            }
            InstructionData::IntCompare { args, cond, .. } => {
                let destination = self.register(answered()?)?;
                let [first, second] = args;
                let left = self.register(first)?;
                let right = self.register(second)?;
                let into = Banked {
                    register: destination,
                    file: IntegerFile,
                };
                let lhs = Banked {
                    register: left,
                    file: IntegerFile,
                };
                let rhs = Banked {
                    register: right,
                    file: IntegerFile,
                };
                let wide = self.function.dfg.value_type(first) == types::I64;
                match (cond, wide) {
                    (IntCC::Equal, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xeq32(operands::Xeq32 { into, lhs, rhs }),
                        )
                    }
                    (IntCC::Equal, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xeq64(operands::Xeq64 { into, lhs, rhs }),
                        )
                    }
                    (IntCC::NotEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xneq32(operands::Xneq32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::NotEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xneq64(operands::Xneq64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::SignedLessThan, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslt32(operands::Xslt32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::SignedLessThan, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslt64(operands::Xslt64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::SignedGreaterThan, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslt32(operands::Xslt32 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::SignedGreaterThan, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslt64(operands::Xslt64 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::SignedLessThanOrEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslteq32(operands::Xslteq32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::SignedLessThanOrEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslteq64(operands::Xslteq64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::SignedGreaterThanOrEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslteq32(operands::Xslteq32 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::SignedGreaterThanOrEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslteq64(operands::Xslteq64 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedLessThan, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xult32(operands::Xult32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedLessThan, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xult64(operands::Xult64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedGreaterThan, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xult32(operands::Xult32 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedGreaterThan, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xult64(operands::Xult64 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedLessThanOrEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xulteq32(operands::Xulteq32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedLessThanOrEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xulteq64(operands::Xulteq64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedGreaterThanOrEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xulteq32(operands::Xulteq32 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedGreaterThanOrEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xulteq64(operands::Xulteq64 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                }
            }
            InstructionData::IntCompareImm { arg, cond, imm, .. } => {
                let destination = self.register(answered()?)?;
                let wide = self.function.dfg.value_type(arg) == types::I64;
                let scratch = self.scratch(1)?;
                self.constant(scratch, imm.bits())?;
                let source = self.register(arg)?;
                let into = Banked {
                    register: destination,
                    file: IntegerFile,
                };
                let lhs = Banked {
                    register: source,
                    file: IntegerFile,
                };
                let rhs = Banked {
                    register: scratch,
                    file: IntegerFile,
                };
                match (cond, wide) {
                    (IntCC::Equal, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xeq32(operands::Xeq32 { into, lhs, rhs }),
                        )
                    }
                    (IntCC::Equal, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xeq64(operands::Xeq64 { into, lhs, rhs }),
                        )
                    }
                    (IntCC::NotEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xneq32(operands::Xneq32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::NotEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xneq64(operands::Xneq64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::SignedLessThan, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslt32(operands::Xslt32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::SignedLessThan, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslt64(operands::Xslt64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::SignedGreaterThan, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslt32(operands::Xslt32 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::SignedGreaterThan, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslt64(operands::Xslt64 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::SignedLessThanOrEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslteq32(operands::Xslteq32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::SignedLessThanOrEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslteq64(operands::Xslteq64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::SignedGreaterThanOrEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslteq32(operands::Xslteq32 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::SignedGreaterThanOrEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xslteq64(operands::Xslteq64 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedLessThan, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xult32(operands::Xult32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedLessThan, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xult64(operands::Xult64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedGreaterThan, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xult32(operands::Xult32 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedGreaterThan, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xult64(operands::Xult64 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedLessThanOrEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xulteq32(operands::Xulteq32 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedLessThanOrEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xulteq64(operands::Xulteq64 {
                                into,
                                lhs,
                                rhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedGreaterThanOrEqual, false) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xulteq32(operands::Xulteq32 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                    (IntCC::UnsignedGreaterThanOrEqual, true) => {
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::Xulteq64(operands::Xulteq64 {
                                into,
                                lhs: rhs,
                                rhs: lhs,
                            }),
                        )
                    }
                }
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
                let address = self.register(arg)?;
                let displacement: i32 = offset.into();
                let integer_value = Banked {
                    register: destination,
                    file: IntegerFile,
                };
                let base = Banked {
                    register: address,
                    file: IntegerFile,
                };
                match (opcode, bank, wide) {
                    (ClifOpcode::Load, Bank::Float, _) => self.float_access(
                        true,
                        wide,
                        arg,
                        destination,
                        displacement,
                    ),
                    (ClifOpcode::Load, _, true) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(arg),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XLoad64LeO32, wide: XLoad64LeO64
                        }
                    }
                    (ClifOpcode::Load, _, false) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(arg),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XLoad32LeO32, wide: XLoad32LeO64
                        }
                    }
                    (ClifOpcode::Uload8, _, _) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(arg),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XLoad8U32O32, wide: XLoad8U32O64
                        }
                    }
                    (ClifOpcode::Sload8, _, _) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(arg),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XLoad8S32O32, wide: XLoad8S32O64
                        }
                    }
                    (ClifOpcode::Uload16, _, _) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(arg),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XLoad16LeU32O32, wide: XLoad16LeU32O64
                        }
                    }
                    (ClifOpcode::Sload16, _, _) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(arg),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XLoad16LeS32O32, wide: XLoad16LeS32O64
                        }
                    }
                    (ClifOpcode::Uload32 | ClifOpcode::Sload32, _, _) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(arg),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XLoad32LeO32, wide: XLoad32LeO64
                        }
                    }
                    _ => {
                        bail!(Unsupported, "an access has no PolyASM spelling")
                    }
                }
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
                let source = self.register(source_value)?;
                let address = self.register(address_value)?;
                let displacement: i32 = offset.into();
                let integer_value = Banked {
                    register: source,
                    file: IntegerFile,
                };
                let base = Banked {
                    register: address,
                    file: IntegerFile,
                };
                match (opcode, bank, wide) {
                    (ClifOpcode::Store, Bank::Float, _) => self.float_access(
                        false,
                        wide,
                        address_value,
                        source,
                        displacement,
                    ),
                    (ClifOpcode::Store, _, true) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(address_value),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XStore64LeO32, wide: XStore64LeO64
                        }
                    }
                    (ClifOpcode::Store, _, false) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(address_value),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XStore32LeO32, wide: XStore32LeO64
                        }
                    }
                    (ClifOpcode::Istore8, _, _) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(address_value),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XStore8O32, wide: XStore8O64
                        }
                    }
                    (ClifOpcode::Istore16, _, _) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(address_value),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XStore16LeO32, wide: XStore16LeO64
                        }
                    }
                    (ClifOpcode::Istore32, _, _) => {
                        integer_access! {
                            body: self.body,
                            address: self.function.dfg.value_type(address_value),
                            value: integer_value, base: base,
                            displacement: displacement,
                            narrow: XStore32LeO32, wide: XStore32LeO64
                        }
                    }
                    _ => {
                        bail!(Unsupported, "an access has no PolyASM spelling")
                    }
                }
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
                let arguments = args.as_slice(&self.function.dfg.value_lists);
                match dedicated_callee(CalleeName {
                    function: self.function,
                    name: external,
                    options: self.options,
                }) {
                    Some(DedicatedCallee::PacketDataRange) => {
                        let [start_value, end_value, length_value] = arguments
                        else {
                            bail!(
                                InvalidData,
                                "a packet range requires start, end, and length"
                            )
                        };
                        let [answer_value] = results else {
                            bail!(
                                InvalidData,
                                "a packet range requires one I8 boolean answer"
                            )
                        };
                        let signature = &self.function.dfg.signatures
                            [self.function.dfg.ext_funcs[func_ref].signature];
                        if signature
                            .params
                            .iter()
                            .map(|parameter| parameter.value_type)
                            .ne([types::I64, types::I64, types::I32])
                            || signature
                                .returns
                                .iter()
                                .map(|answer| answer.value_type)
                                .ne([types::I8])
                            || self.function.dfg.value_type(*start_value)
                                != types::I64
                            || self.function.dfg.value_type(*end_value)
                                != types::I64
                            || self.function.dfg.value_type(*length_value)
                                != types::I32
                            || self.function.dfg.value_type(*answer_value)
                                != types::I8
                        {
                            bail!(
                                InvalidData,
                                "a packet range signature must be (I64, I64, I32) -> I8"
                            )
                        }
                        let length_value =
                            self.function.dfg.resolve_aliases(*length_value);
                        let ValueDef::Result(constant, 0) =
                            self.function.dfg.value_def(length_value)
                        else {
                            bail!(
                                InvalidData,
                                "a packet range length must be an I32 constant"
                            )
                        };
                        let InstructionData::UnaryImm {
                            opcode: ClifOpcode::Iconst,
                            imm,
                        } = self.function.dfg.insts[constant]
                        else {
                            bail!(
                                InvalidData,
                                "a packet range length must be an I32 constant"
                            )
                        };
                        let length = u32::try_from(imm.bits()).or_else(|_| {
                            i32::try_from(imm.bits()).map(i32::cast_unsigned)
                        }).map_err(|_| error!(InvalidData, "a packet range length exceeds its unsigned I32 immediate"))?;
                        let answer = self.register(*answer_value)?;
                        let start = self.register(*start_value)?;
                        let end = self.register(*end_value)?;
                        self.body.packet(PacketRow {
                            answer,
                            constant: Some(length),
                            context: start,
                            opcode: Opcode::PacketDataRange,
                            operand: Some(end),
                        })?;
                        return Ok(());
                    }
                    Some(DedicatedCallee::EpipeRunHost) => {
                        let [
                            return_slot_value,
                            command_pointer_value,
                            command_length_value,
                        ] = arguments
                        else {
                            bail!(
                                InvalidData,
                                "an ePipe host run must name its return slot, command pointer, and command length"
                            )
                        };
                        let [answer_value] = results else {
                            bail!(
                                InvalidData,
                                "an ePipe host run must answer one integer work ID"
                            )
                        };
                        if !matches!(
                            bank_of(
                                self.function.dfg.value_type(*answer_value)
                            ),
                            Some(Bank::Integer)
                        ) {
                            bail!(
                                InvalidData,
                                "an ePipe host run answer must occupy one integer register"
                            )
                        }
                        if !matches!(
                            bank_of(
                                self.function
                                    .dfg
                                    .value_type(*return_slot_value)
                            ),
                            Some(Bank::Integer)
                        ) {
                            bail!(
                                InvalidData,
                                "an ePipe host run return slot must occupy one integer register"
                            )
                        }
                        if !matches!(
                            bank_of(
                                self.function
                                    .dfg
                                    .value_type(*command_pointer_value)
                            ),
                            Some(Bank::Integer)
                        ) {
                            bail!(
                                InvalidData,
                                "an ePipe host run command pointer must occupy one integer register"
                            )
                        }
                        if !matches!(
                            bank_of(
                                self.function
                                    .dfg
                                    .value_type(*command_length_value)
                            ),
                            Some(Bank::Integer)
                        ) {
                            bail!(
                                InvalidData,
                                "an ePipe host run command length must occupy one integer register"
                            )
                        }
                        let answer = self.register(*answer_value)?;
                        let return_slot = self.register(*return_slot_value)?;
                        let command_pointer =
                            self.register(*command_pointer_value)?;
                        let command_length =
                            self.register(*command_length_value)?;
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::EpipeRunHost(operands::EpipeRunHost {
                                answer: Banked {
                                    register: answer,
                                    file: IntegerFile,
                                },
                                return_slot: Banked {
                                    register: return_slot,
                                    file: IntegerFile,
                                },
                                command_pointer: Banked {
                                    register: command_pointer,
                                    file: IntegerFile,
                                },
                                command_length: Banked {
                                    register: command_length,
                                    file: IntegerFile,
                                },
                            }),
                        )?;
                        return Ok(());
                    }
                    Some(DedicatedCallee::RuntimeWorkRead) => {
                        let [] = arguments else {
                            bail!(
                                InvalidData,
                                "reading the current runtime work must name no operands"
                            )
                        };
                        let [answer_value] = results else {
                            bail!(
                                InvalidData,
                                "reading the current runtime work must answer one integer work ID"
                            )
                        };
                        if !matches!(
                            bank_of(
                                self.function.dfg.value_type(*answer_value)
                            ),
                            Some(Bank::Integer)
                        ) {
                            bail!(
                                InvalidData,
                                "the current runtime work ID must occupy one integer register"
                            )
                        }
                        let answer = self.register(*answer_value)?;
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::RuntimeWorkRead(
                                operands::RuntimeWorkRead {
                                    answer: Banked {
                                        register: answer,
                                        file: IntegerFile,
                                    },
                                },
                            ),
                        )?;
                        return Ok(());
                    }
                    Some(DedicatedCallee::RuntimeWorkAbort) => {
                        let [target_value] = arguments else {
                            bail!(
                                InvalidData,
                                "aborting runtime work must name one target"
                            )
                        };
                        let [] = results else {
                            bail!(
                                InvalidData,
                                "aborting runtime work must answer no value"
                            )
                        };
                        if !matches!(
                            bank_of(
                                self.function.dfg.value_type(*target_value)
                            ),
                            Some(Bank::Integer)
                        ) {
                            bail!(
                                InvalidData,
                                "an aborted runtime target must occupy one integer register"
                            )
                        }
                        let target = self.register(*target_value)?;
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::RuntimeWorkAbort(
                                operands::RuntimeWorkAbort {
                                    target: Banked {
                                        register: target,
                                        file: IntegerFile,
                                    },
                                },
                            ),
                        )?;
                        return Ok(());
                    }
                    Some(DedicatedCallee::RuntimeWorkWake) => {
                        let [target_value] = arguments else {
                            bail!(
                                InvalidData,
                                "waking runtime work must name one target"
                            )
                        };
                        let [] = results else {
                            bail!(
                                InvalidData,
                                "waking runtime work must answer no value"
                            )
                        };
                        if !matches!(
                            bank_of(
                                self.function.dfg.value_type(*target_value)
                            ),
                            Some(Bank::Integer)
                        ) {
                            bail!(
                                InvalidData,
                                "a woken runtime target must occupy one integer register"
                            )
                        }
                        let target = self.register(*target_value)?;
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::RuntimeWorkWake(
                                operands::RuntimeWorkWake {
                                    target: Banked {
                                        register: target,
                                        file: IntegerFile,
                                    },
                                },
                            ),
                        )?;
                        return Ok(());
                    }
                    Some(DedicatedCallee::RuntimeWorkWakeCurrent) => {
                        let [] = arguments else {
                            bail!(
                                InvalidData,
                                "waking the current runtime work must name no operands"
                            )
                        };
                        let [] = results else {
                            bail!(
                                InvalidData,
                                "waking the current runtime work must answer no value"
                            )
                        };
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::RuntimeWorkWakeCurrent(
                                operands::RuntimeWorkWakeCurrent {},
                            ),
                        )?;
                        return Ok(());
                    }
                    None => {}
                }
                match external {
                    ExternalName::LibCall(LibCall::Memcpy) => {
                        let [destination_value, source_value, count_value] =
                            arguments
                        else {
                            bail!(
                                InvalidData,
                                "a memory copy carries an invalid operand count"
                            )
                        };
                        let destination = self.register(*destination_value)?;
                        let source = self.register(*source_value)?;
                        let fixed =
                            match self.function.dfg.value_def(*count_value) {
                                ValueDef::Result(constant, 0) => {
                                    match self.function.dfg.insts[constant] {
                                        InstructionData::UnaryImm {
                                            opcode: ClifOpcode::Iconst,
                                            imm,
                                        } => Some(imm.bits()),
                                        _ => None,
                                    }
                                }
                                _ => None,
                            };
                        match fixed {
                            Some(8) => {
                                ::polytime_core::machine::Emitter::emit(
                                    &mut self.body,
                                    &OpCode::MemoryCopy8(
                                        operands::MemoryCopy8 {
                                            destination: Banked {
                                                register: destination,
                                                file: IntegerFile,
                                            },
                                            source: Banked {
                                                register: source,
                                                file: IntegerFile,
                                            },
                                        },
                                    ),
                                )?;
                            }
                            Some(64) => {
                                ::polytime_core::machine::Emitter::emit(
                                    &mut self.body,
                                    &OpCode::MemoryCopy64(
                                        operands::MemoryCopy64 {
                                            destination: Banked {
                                                register: destination,
                                                file: IntegerFile,
                                            },
                                            source: Banked {
                                                register: source,
                                                file: IntegerFile,
                                            },
                                        },
                                    ),
                                )?;
                            }
                            _ => {
                                let count = self.register(*count_value)?;
                                ::polytime_core::machine::Emitter::emit(
                                    &mut self.body,
                                    &OpCode::MemoryCopy(operands::MemoryCopy {
                                        destination: Banked {
                                            register: destination,
                                            file: IntegerFile,
                                        },
                                        source: Banked {
                                            register: source,
                                            file: IntegerFile,
                                        },
                                        count: Banked {
                                            register: count,
                                            file: IntegerFile,
                                        },
                                    }),
                                )?;
                            }
                        }
                        if let Some(result) = results.first() {
                            let answer = self.register(*result)?;
                            self.moves(&[(
                                answer,
                                destination,
                                Bank::Integer,
                            )])?;
                        }
                        return Ok(());
                    }
                    ExternalName::LibCall(LibCall::Memmove) => {
                        let [destination_value, source_value, count_value] =
                            arguments
                        else {
                            bail!(
                                InvalidData,
                                "a memory move carries an invalid operand count"
                            )
                        };
                        let destination = self.register(*destination_value)?;
                        let source = self.register(*source_value)?;
                        let count = self.register(*count_value)?;
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::MemoryMove(operands::MemoryMove {
                                destination: Banked {
                                    register: destination,
                                    file: IntegerFile,
                                },
                                source: Banked {
                                    register: source,
                                    file: IntegerFile,
                                },
                                count: Banked {
                                    register: count,
                                    file: IntegerFile,
                                },
                            }),
                        )?;
                        if let Some(result) = results.first() {
                            let answer = self.register(*result)?;
                            self.moves(&[(
                                answer,
                                destination,
                                Bank::Integer,
                            )])?;
                        }
                        return Ok(());
                    }
                    ExternalName::LibCall(LibCall::Memset) => {
                        let [destination_value, fill_value, count_value] =
                            arguments
                        else {
                            bail!(
                                InvalidData,
                                "a memory set carries an invalid operand count"
                            )
                        };
                        let destination = self.register(*destination_value)?;
                        let fill = self.register(*fill_value)?;
                        let count = self.register(*count_value)?;
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::MemorySet(operands::MemorySet {
                                destination: Banked {
                                    register: destination,
                                    file: IntegerFile,
                                },
                                fill: Banked {
                                    register: fill,
                                    file: IntegerFile,
                                },
                                count: Banked {
                                    register: count,
                                    file: IntegerFile,
                                },
                            }),
                        )?;
                        if let Some(result) = results.first() {
                            let answer = self.register(*result)?;
                            self.moves(&[(
                                answer,
                                destination,
                                Bank::Integer,
                            )])?;
                        }
                        return Ok(());
                    }
                    ExternalName::LibCall(LibCall::Memcmp) => {
                        let [left_value, right_value, count_value] = arguments
                        else {
                            bail!(
                                InvalidData,
                                "a memory comparison carries an invalid operand count"
                            )
                        };
                        let answer = self.register(answered()?)?;
                        let left = self.register(*left_value)?;
                        let right = self.register(*right_value)?;
                        let count = self.register(*count_value)?;
                        ::polytime_core::machine::Emitter::emit(
                            &mut self.body,
                            &OpCode::MemoryCompare(operands::MemoryCompare {
                                answer: Banked {
                                    register: answer,
                                    file: IntegerFile,
                                },
                                lhs: Banked {
                                    register: left,
                                    file: IntegerFile,
                                },
                                rhs: Banked {
                                    register: right,
                                    file: IntegerFile,
                                },
                                count: Banked {
                                    register: count,
                                    file: IntegerFile,
                                },
                            }),
                        )?;
                        return Ok(());
                    }
                    _ => {}
                }
                let record = match record_of(self.function, external) {
                    Some(record) => record,
                    None => bail!(
                        Unsupported,
                        "a call names something outside the unit"
                    ),
                };
                let mut pairs = Vec::with_capacity(arguments.len());
                for (index, value) in arguments.iter().enumerate() {
                    let Some(into) = Register::EVERY.get(index).copied() else {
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
                }
                self.moves(&pairs)?;
                match arguments.len() {
                    1 => ::polytime_core::machine::Emitter::emit(
                        &mut self.body,
                        &OpCode::Call1(operands::Call1 {
                            argument0: Banked {
                                register: Register::R0,
                                file: IntegerFile,
                            },
                            record,
                        }),
                    )?,
                    2 => ::polytime_core::machine::Emitter::emit(
                        &mut self.body,
                        &OpCode::Call2(operands::Call2 {
                            argument0: Banked {
                                register: Register::R0,
                                file: IntegerFile,
                            },
                            argument1: Banked {
                                register: Register::R1,
                                file: IntegerFile,
                            },
                            record,
                        }),
                    )?,
                    3 => ::polytime_core::machine::Emitter::emit(
                        &mut self.body,
                        &OpCode::Call3(operands::Call3 {
                            argument0: Banked {
                                register: Register::R0,
                                file: IntegerFile,
                            },
                            argument1: Banked {
                                register: Register::R1,
                                file: IntegerFile,
                            },
                            argument2: Banked {
                                register: Register::R2,
                                file: IntegerFile,
                            },
                            record,
                        }),
                    )?,
                    _ => bail!(
                        Unsupported,
                        "a call carries an arity PolyASM has no spelling for"
                    ),
                }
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
                let target = self.edge(&destination)?;
                ::polytime_core::machine::Emitter::emit(
                    &mut self.body,
                    &OpCode::Jump(operands::Jump { target }),
                )
            }
            InstructionData::Brif { arg, blocks, .. } => {
                let condition = self.register(arg)?;
                let resume = self.body.label();
                let Some(resume_target) = u32::try_from_usize(resume) else {
                    bail!(InvalidData, "a branch label exceeds its target")
                };
                ::polytime_core::machine::Emitter::emit(
                    &mut self.body,
                    &OpCode::BrIf(operands::BrIf {
                        condition: Banked {
                            register: condition,
                            file: IntegerFile,
                        },
                        target: resume_target,
                    }),
                )?;
                let [then_call, else_call] = &blocks;
                let otherwise_target = self.edge(else_call)?;
                ::polytime_core::machine::Emitter::emit(
                    &mut self.body,
                    &OpCode::Jump(operands::Jump {
                        target: otherwise_target,
                    }),
                )?;
                self.body.bind(resume)?;
                let then_target = self.edge(then_call)?;
                ::polytime_core::machine::Emitter::emit(
                    &mut self.body,
                    &OpCode::Jump(operands::Jump {
                        target: then_target,
                    }),
                )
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
                ::polytime_core::machine::Emitter::emit(
                    &mut self.body,
                    &OpCode::Ret(operands::Ret {}),
                )
            }
            InstructionData::NullAry {
                opcode: ClifOpcode::Nop,
            } => ::polytime_core::machine::Emitter::emit(
                &mut self.body,
                &OpCode::Nop(operands::Nop {}),
            ),
            _ => bail!(
                Unsupported,
                "an instruction survived the mid-end with no PolyASM spelling"
            ),
        }
    }
}

/// Lowers one optimized Cranelift function into PolyASM instruction records.
#[::wasm_direct_core::tracing::instrument(
    name = "clif_lower",
    level = Level::INFO,
    skip(function, options),
    err(Display),
)]
pub fn lower<const REGISTERS: usize>(
    function: &Function,
    options: &Options,
) -> Result<Lowered> {
    for (index, symbol) in options.symbols.iter().enumerate() {
        if options.symbols[..index]
            .iter()
            .any(|earlier| earlier.reference == symbol.reference)
        {
            bail!(
                InvalidData,
                "a Cranelift external reference has more than one symbol identity"
            )
        }
    }
    if !function.sized_stack_slots.is_empty()
        || !function.dynamic_stack_slots.is_empty()
    {
        bail!(
            InvalidData,
            "a raised record took a frame, so a local never reached SSA"
        )
    }
    let assignment = allocate::<REGISTERS>(function, options)?;
    let mut body = Body::new(OPERAND_OFFSET);
    for _ in 0..function.dfg.blocks.len() {
        body.label();
    }
    let mut emitter = Emitter::<REGISTERS> {
        assignment,
        body,
        function,
        options,
    };

    if let Some(entry) = function.layout.entry_block() {
        let parameters = function.dfg.block_params(entry);
        let mut homed = Vec::with_capacity(parameters.len());
        for (index, parameter) in parameters.iter().enumerate() {
            let from = match index {
                0 => options.result_register,
                _ => match Register::EVERY.get(index).copied() {
                    Some(register) => register,
                    None => {
                        bail!(
                            InvalidData,
                            "a record takes an argument past a register number"
                        )
                    }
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
        emitter.body.bind(block.as_u32().to_usize())?;
        for instruction in function.layout.block_insts(block) {
            emitter.instruction(instruction)?;
        }
    }

    let emitted = emitter.body.finish()?;
    let instructions = wire(::polyasm_format::executable::instructions(
        emitted.stream.bytes(),
        emitted.stream.code_size(),
    ))?;
    let records = instructions
        .map(|instruction| InstructionRecord {
            advance: instruction.advance(),
            opcode: instruction.opcode(),
            operand_offset: instruction.operand_offset(),
            operands: instruction.operands().to_vec(),
        })
        .collect();
    Ok(Lowered {
        records,
        relocations: emitted.relocations,
    })
}
