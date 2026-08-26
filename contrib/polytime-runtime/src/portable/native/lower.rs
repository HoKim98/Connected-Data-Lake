//! CLIF construction for one PolyASM executable-ISA record.
//!
//! One record becomes one Cranelift function whose single parameter is the
//! address of a [`crate::portable::native::Registers`]. Every guest register
//! is therefore a field load and a field store rather than a host register:
//! the PolyASM machine shares its file across calls, so keeping it addressable
//! is what makes a compiled callee interchangeable with an interpreted one
//! while the liveness pass that promotes it is still being written.
//!
//! The four memory window fields are read once into SSA values at entry
//! instead of per access, so those four loads are loop-invariant and hoist.
//! The address arithmetic built on them does not: its other root is the base
//! register, read through `get`, and that load is neither `readonly` nor
//! `can_move`, so the chain hanging off it is not egraph-pure and stays where
//! it is. Only the window reads are hoisted here, not the resolution.

extern crate alloc;

use alloc::vec::Vec;

use cranelift_codegen::ir::{
    AbiParam, Block, BlockArg, Function as ClifFunction, InstBuilder,
    JumpTableData, MemFlags, Signature, UserFuncName, Value,
    condcodes::{FloatCC, IntCC},
    types,
};
use cranelift_codegen::ir::AliasRegion;
use polyasm_format::executable::ScalarType;
use cranelift_codegen::isa::OwnedTargetIsa;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use polyasm_format::executable::Opcode;

use crate::{
    error::{ErrorKind, Result},
    portable::{
        decode::{Instruction, Program},
        memory::PORTABLE_STACK_BASE,
        native::refused,
    },
};

/// Byte size of the register file record the compiled body is handed.
pub(super) const REGISTERS_BYTES: usize =
    32 * 8 + 32 * 8 + 8 * 9 + 8 * 8 + 8 * 7;

/// Byte offset of the integer register file inside that record.
pub(super) const INTEGER_OFFSET: i32 = 0;
/// Byte offset of the floating register file inside that record.
pub(super) const FLOATING_OFFSET: i32 = 32 * 8;
/// Byte offset of the linear-memory base pointer inside that record.
pub(super) const LINEAR_BASE_OFFSET: i32 = 64 * 8;
/// Byte offset of the linear-memory byte length inside that record.
pub(super) const LINEAR_LEN_OFFSET: i32 = 64 * 8 + 8;
/// Byte offset of the private-stack base pointer inside that record.
pub(super) const STACK_BASE_OFFSET: i32 = 64 * 8 + 16;
/// Byte offset of the private-stack byte length inside that record.
pub(super) const STACK_LEN_OFFSET: i32 = 64 * 8 + 24;
/// Byte offset of the program counter a refusal reports.
pub(super) const FAULT_PC_OFFSET: i32 = 64 * 8 + 32;
/// Byte offset of the instruction budget this call spends down.
pub(super) const FUEL_OFFSET: i32 = 64 * 8 + 40;
/// Byte offset of the erased host provider the shim re-types.
pub(super) const HOST_OFFSET: i32 = 64 * 8 + 48;
/// Byte offset of the erased guest memory the shim re-types.
pub(super) const MEMORY_OFFSET: i32 = 64 * 8 + 56;
/// Byte offset of the value one host operation returned.
pub(super) const HOSTCALL_RESULT_OFFSET: i32 = 64 * 8 + 64;
/// Byte offset of the argument table one host operation reads.
pub(super) const HOSTCALL_ARGS_OFFSET: i32 = 64 * 8 + 72;
/// Byte offset of the counted call depth the ceiling is tested against.
pub(super) const CALL_DEPTH_OFFSET: i32 = 64 * 8 + 136;
/// Byte offset of the counted call ceiling the caller's limits named.
pub(super) const CALL_LIMIT_OFFSET: i32 = 64 * 8 + 144;
/// Byte offset of the record a refusal names.
pub(super) const FAULT_RECORD_OFFSET: i32 = 64 * 8 + 152;
/// Byte offset of the kind a [`STATUS_KIND`] refusal carries.
pub(super) const FAULT_KIND_OFFSET: i32 = 64 * 8 + 160;
/// Byte offset of the guest frame pointer.
pub(super) const FP_OFFSET: i32 = 64 * 8 + 168;
/// Byte offset of the guest link register.
pub(super) const LR_OFFSET: i32 = 64 * 8 + 176;
/// Byte offset of the lowest private-stack offset a store reached.
pub(super) const STACK_FLOOR_OFFSET: i32 = 64 * 8 + 184;

/// Access flags for the register-file record the body is handed.
///
/// `alias_analysis` groups every access with no region together, so one guest
/// store would otherwise invalidate the forwarding of every later register
/// load. The record and the guest's own memory are disjoint by construction,
/// so naming them apart is what lets a register load survive a guest store.
fn context_flags() -> MemFlags {
    MemFlags::trusted().with_alias_region(Some(AliasRegion::Vmctx))
}

/// Access flags for the guest's own linear memory and private stack.
fn guest_flags() -> MemFlags {
    MemFlags::new().with_alias_region(Some(AliasRegion::Heap))
}

/// Access flags for the entry table a direct call reaches its callee through.
///
/// Every slot is written once, before any compiled body runs, and never
/// again, so the load is genuinely `readonly` and may be moved: a call in a
/// loop reads the same address every iteration and the read hoists out.
fn table_flags() -> MemFlags {
    MemFlags::trusted()
        .with_readonly()
        .with_can_move()
        .with_alias_region(Some(AliasRegion::Table))
}

/// The status a compiled body returns when every instruction retired.
pub(super) const STATUS_OK: i64 = 0;
/// The status a compiled body returns when an access left every window.
pub(super) const STATUS_MEMORY_OUT_OF_BOUNDS: i64 = 1;
/// The status a compiled body returns when it retired a `Trap`.
pub(super) const STATUS_TRAP: i64 = 2;
/// The status a compiled body returns when its instruction budget ran out.
pub(super) const STATUS_FUEL_EXHAUSTED: i64 = 3;
/// The status a compiled body returns when a host operation refused.
///
/// The shim leaves the refusal's own kind in `hostcall_result`, so the caller
/// reports what the provider reported rather than one blanket kind.
pub(super) const STATUS_HOST: i64 = 4;
/// The status a compiled body returns when it names its own refusal kind.
///
/// The frame and call opcodes raise five different kinds between them, so
/// the kind is written into the record and the status says only that one is
/// waiting there. A status per kind would grow with every opcode lowered.
pub(super) const STATUS_KIND: i64 = 5;
/// The status a compiled callee returns when it resumed its caller.
///
/// A return through a link register is not the end of the entered call: the
/// caller that placed the link register continues at it. Only a return
/// through the absent link register ends the call, and that one is
/// [`STATUS_OK`].
pub(super) const STATUS_RETURN: i64 = 6;

/// The absent link register, meaning a return leaves the entered call.
const LINK_REGISTER_SENTINEL: i64 =
    crate::portable::abi::LINK_REGISTER_SENTINEL as i64;
/// Width of one pushed machine word on the guest stack.
const POINTER_BYTES: i64 = crate::portable::abi::POINTER_BYTES as i64;
/// The integer register holding the guest stack pointer.
const STACK_POINTER: u8 = crate::portable::abi::STACK_POINTER as u8;
/// Lowest address the guest stack pointer may name.
const STACK_FLOOR: i64 = PORTABLE_STACK_BASE as i64;
/// Highest address the guest stack pointer may name.
const STACK_CEILING: i64 =
    PORTABLE_STACK_BASE as i64 + crate::portable::memory::PORTABLE_STACK_BYTES as i64;

/// The memory windows and register file one body resolves addresses through.
struct Windows {
    /// The SSA variable standing for each promoted integer register.
    ///
    /// A register with a variable here lives in whatever host register the
    /// allocator gives it and crosses a back edge as a block parameter, which
    /// is what [`get`] and [`set`] read and write instead of the register
    /// file. A register with none is still a field load and a field store.
    ///
    /// The file itself is only made to agree with these variables where
    /// something outside this body reads it: `enter` reads the integer bank
    /// after [`STATUS_OK`], a caller reads it after [`STATUS_RETURN`], and a
    /// callee entered through [`Lowering::resume`] shares it. Every other
    /// return hands the file to a caller that drops it unread, so nothing is
    /// written back on a refusal.
    integer: [Option<Variable>; 32],
    linear_base: Value,
    linear_len: Value,
    registers: Value,
    stack_base: Value,
    stack_len: Value,
}

/// Everything one lowering plants as a constant rather than looks up.
///
/// All five are fixed for the whole of one call, so a body carries the
/// answers rather than the questions: no provider table is consulted, no
/// budget flag is tested, and a guest with no non-writable data emits no
/// read-only test at all.
#[derive(Clone)]
pub(super) struct Shims {
    /// Address of the monomorphized shim one atomic access is performed by.
    pub(super) atomic: usize,
    /// Address of the monomorphized host shim a host operation calls.
    pub(super) host: usize,
    /// Whether the emitted body charges an instruction budget as it retires.
    pub(super) metered: bool,
    /// Address of the monomorphized shim a store's exact read-only test uses.
    pub(super) readonly: usize,
    /// The one range covering every non-writable byte, or none.
    pub(super) hull: Option<::core::ops::Range<usize>>,
    /// Address of the entry table a direct call reaches its callee through.
    pub(super) table: usize,
    /// Address of the sorted `(pc, slot)` index an indirect call resolves in.
    pub(super) index: usize,
    /// How many records that index holds.
    pub(super) index_len: u64,
}

/// One record's decoded body, ready to be lowered.
pub(super) struct Lowering<'a> {
    /// The decoded instructions of exactly this record, in program order.
    body: &'a [Instruction],
    /// The whole decoded program, which a call resolves its callee through.
    program: &'a Program,
    /// The addresses and compile-time answers this body plants directly.
    shims: Shims,
    /// Whether the emitted body charges an instruction budget as it retires.
    ///
    /// An unbounded budget cannot be exhausted, so charging one would only
    /// add a load, a compare, a branch and a store to every instruction --
    /// work the engine this lane is measured against does not do either, its
    /// own fuel being off by default. The charge is therefore emitted only
    /// when a ceiling exists to enforce.
    metered: bool,
    /// Program-wide index this body starts at, subtracted from every target.
    origin: u32,
    /// The record being lowered, named by every refusal it raises.
    record: u32,
}

impl<'a> Lowering<'a> {
    /// Borrows one record's decoded body out of the program.
    pub(super) fn new(
        program: &'a Program,
        record: u32,
        shims: Shims,
    ) -> Result<Self> {
        let (origin, body) = program
            .body_of(record)
            .filter(|(_, body)| !body.is_empty())
            .ok_or_else(|| refused(record, u32::MAX))?;
        let metered = shims.metered;
        Ok(Self {
            body,
            program,
            shims,
            metered,
            origin,
            record,
        })
    }

    /// Returns the block one transfer reaches, or the one that follows it.
    ///
    /// Both destinations must already lead a block: `leaders` marked every
    /// named target and every position after a transfer, so a position that
    /// leads none here is a partition this lowering did not build and is
    /// refused rather than resolved to a neighbour.
    fn block(
        &self,
        blocks: &[Option<Block>],
        instruction: &Instruction,
        position: usize,
        taken: bool,
    ) -> Result<Block> {
        let destination = if taken {
            self.local(instruction.target_index, instruction.pc)?
        } else {
            position + 1
        };
        blocks
            .get(destination)
            .copied()
            .flatten()
            .ok_or_else(|| refused(self.record, instruction.pc))
    }

    /// Returns the body position one program-wide transfer index names.
    ///
    /// A transfer that leaves this record is not a branch but a tail entry
    /// into another body, which this lane does not lower yet, so it is
    /// refused by position rather than silently clamped into range.
    fn local(&self, index: u32, pc: u32) -> Result<usize> {
        index
            .checked_sub(self.origin)
            .map(|local| local as usize)
            .filter(|&local| local < self.body.len())
            .ok_or_else(|| refused(self.record, pc))
    }

    /// Returns every body position that begins a basic block.
    ///
    /// A position is a leader when a transfer names it or when it follows one,
    /// which is the standard partition and the one the decoded program already
    /// carries resolved indices for.
    fn leaders(&self, reached: &[bool]) -> Result<Vec<bool>> {
        let mut leaders = alloc::vec![false; self.body.len()];
        leaders[0] = true;
        for (position, instruction) in self.body.iter().enumerate() {
            if !reached[position] || !transfers(instruction.opcode) {
                continue;
            }
            if instruction.target_index != crate::portable::decode::NO_INDEX {
                let target =
                    self.local(instruction.target_index, instruction.pc)?;
                leaders[target] = true;
            }
            for target in &instruction.targets {
                leaders[self.local(*target, instruction.pc)?] = true;
            }
            if let Some(next) = leaders.get_mut(position + 1) {
                *next = true;
            }
        }
        Ok(leaders)
    }

    /// Returns every body position the entry can actually reach.
    ///
    /// The switch loop never fetches an instruction control flow does not
    /// arrive at, so an unlowered opcode sitting in dead code costs it
    /// nothing. Lowering every position regardless would refuse a body the
    /// other lane runs, which is a refusal the guest did not earn.
    fn reachable(&self) -> Result<Vec<bool>> {
        let mut reached = alloc::vec![false; self.body.len()];
        let mut pending = alloc::vec![0_usize];
        while let Some(position) = pending.pop() {
            if reached[position] {
                continue;
            }
            reached[position] = true;
            let instruction = &self.body[position];
            let opcode = instruction.opcode;
            if opcode != Opcode::Ret && opcode != Opcode::Trap {
                // A call names a whole other body, not a position in this
                // one: it returns here rather than transferring away, so its
                // target is a compilation root and not a local successor.
                if instruction.target_index != crate::portable::decode::NO_INDEX
                    && !calls(opcode)
                {
                    pending.push(
                        self.local(instruction.target_index, instruction.pc)?,
                    );
                }
                // A jump table names its arms in `targets` rather than in
                // `target_index`, so a walk that read only the latter would
                // call every arm dead and refuse to lower any of them.
                for target in &instruction.targets {
                    pending.push(self.local(*target, instruction.pc)?);
                }
                // Everything but an unconditional transfer also falls through.
                if opcode != Opcode::Jump && position + 1 < self.body.len() {
                    pending.push(position + 1);
                }
            }
        }
        Ok(reached)
    }

    /// Returns which integer registers this body keeps in SSA variables.
    ///
    /// Nothing about correctness rides on this answer. [`get`] and [`set`]
    /// both consult the same table, so a register is either in variables for
    /// the whole of one body or in the register file for the whole of it, and
    /// either spelling carries the same values. What the answer decides is
    /// only what a body pays: a promoted register costs one load at entry,
    /// one store at each of the two returns that hand the file onward, and a
    /// store and a load around every call -- against the load or store per
    /// use that the register file charges.
    ///
    /// So this over-approximates on purpose. `regs` is a fixed six-slot array
    /// whose unused slots read as register zero, and the opcodes that reach a
    /// register some other way -- a call's argument landing sites, a host
    /// operation's argument bank, a frame mask's saved half -- are named here
    /// rather than decoded. A register named that the body never touches
    /// costs an entry load nothing else reads; one missed costs only the
    /// memory traffic this lane already pays today.
    fn promoted(&self, reached: &[bool]) -> [bool; 32] {
        let mut wanted = [false; 32];
        // The stack pointer is read and written by every stack and frame
        // opcode without ever appearing in `regs`.
        wanted[usize::from(STACK_POINTER)] = true;
        for (position, instruction) in self.body.iter().enumerate() {
            if !reached[position] {
                continue;
            }
            for register in instruction.regs {
                if let Some(slot) = wanted.get_mut(usize::from(register)) {
                    *slot = true;
                }
            }
            match instruction.opcode {
                // The arguments land in `x0..arity`, which are written rather
                // than named, and a host operation reads its arguments from
                // the low bank and leaves its result in `x0`.
                Opcode::Call1
                | Opcode::Call2
                | Opcode::Call3
                | Opcode::Call4
                | Opcode::CallIndirectHost => {
                    for register in 0..8 {
                        wanted[register] = true;
                    }
                }
                // A frame mask names the saved half of the bank by bit.
                Opcode::PushFrameSave | Opcode::PopFrameRestore => {
                    for bit in 0..16 {
                        if instruction.aux & (1 << bit) != 0 {
                            wanted[16 + bit] = true;
                        }
                    }
                }
                _ => {}
            }
        }
        wanted
    }

    /// Lowers this record into one Cranelift function.
    ///
    /// Every opcode with no lowering yet is refused by name here rather than
    /// left to an arm that emits something plausible: a body that compiles
    /// without carrying the guest's meaning is worse than one that does not
    /// compile.
    pub(super) fn build(
        self,
        isa: &OwnedTargetIsa,
    ) -> Result<(ClifFunction, Vec<u32>, Vec<u32>)> {
        let mut function = ClifFunction::with_name_signature(
            UserFuncName::default(),
            entry_signature(isa.default_call_conv()),
        );
        let mut context = FunctionBuilderContext::new();
        let mut builder = FunctionBuilder::new(&mut function, &mut context);

        let reached = self.reachable()?;
        let leaders = self.leaders(&reached)?;

        let entry = builder.create_block();
        builder.append_block_params_for_function_params(entry);
        builder.switch_to_block(entry);
        let registers = builder.block_params(entry)[0];
        // One load per promoted register, here and nowhere else: from this
        // point the variable is the register, and the frontend carries it
        // across a back edge as a block parameter rather than through memory.
        let mut integer = [None; 32];
        for (register, promote) in self.promoted(&reached).into_iter().enumerate()
        {
            if !promote {
                continue;
            }
            let variable = builder.declare_var(types::I64);
            let value = field(
                &mut builder,
                registers,
                INTEGER_OFFSET + register as i32 * 8,
            );
            builder.def_var(variable, value);
            integer[register] = Some(variable);
        }
        // Read once, used by every access: this is what keeps the window
        // resolution loop-invariant and therefore hoistable.
        let windows = Windows {
            integer,
            linear_base: field(&mut builder, registers, LINEAR_BASE_OFFSET),
            linear_len: field(&mut builder, registers, LINEAR_LEN_OFFSET),
            registers,
            stack_base: field(&mut builder, registers, STACK_BASE_OFFSET),
            stack_len: field(&mut builder, registers, STACK_LEN_OFFSET),
        };
        // A position that leads no block carries `None`: Cranelift reserves
        // the all-ones entity index, so a sentinel `Block` is not available
        // to stand in for one.
        let blocks: Vec<Option<Block>> = leaders
            .iter()
            .map(|&leads| leads.then(|| builder.create_block()))
            .collect();
        let fault = builder.create_block();
        let exhausted = builder.create_block();
        let host = builder.create_block();
        // One refusal block serves every named kind: the program counter and
        // the kind arrive as block parameters, so lowering an opcode that
        // refuses a new way costs no block and no status.
        let kinds = builder.create_block();
        builder.append_block_param(kinds, types::I64);
        builder.append_block_param(kinds, types::I64);
        let mut called = Vec::new();
        let mut addressed = Vec::new();

        let first = blocks[0].ok_or_else(|| refused(self.record, 0))?;
        builder.ins().jump(first, &[]);
        builder.seal_block(entry);

        let mut current = None;
        for (position, instruction) in self.body.iter().enumerate() {
            if !reached[position] {
                continue;
            }
            if let Some(block) = blocks[position] {
                if current.is_some() {
                    builder.ins().jump(block, &[]);
                }
                builder.switch_to_block(block);
                current = Some(block);
            }
            if self.metered {
                spend_fuel(&mut builder, &windows, exhausted, instruction.pc);
            }
            let terminated = self.instruction(
                &mut builder,
                &windows,
                &blocks,
                Exits { fault, host, kinds },
                &mut called,
                &mut addressed,
                position,
                instruction,
            )?;
            if terminated {
                current = None;
            }
        }
        // A body whose last reachable instruction does not transfer runs on
        // into whatever the linked image placed after it, which is a
        // neighbouring record rather than a return. Synthesizing a return
        // here would answer that guest with a value the switch loop never
        // produces, so the body is refused instead.
        if current.is_some() {
            return Err(refused(self.record, self.body[self.body.len() - 1].pc));
        }

        // Every exit names the record it left. The shim writes its own,
        // because the host operation it refused is the one it was handed.
        for (block, status) in [
            (exhausted, STATUS_FUEL_EXHAUSTED),
            (fault, STATUS_MEMORY_OUT_OF_BOUNDS),
        ] {
            builder.switch_to_block(block);
            builder.seal_block(block);
            self.fault_record(&mut builder, &windows);
            let status = builder.ins().iconst(types::I32, status);
            builder.ins().return_(&[status]);
        }

        builder.switch_to_block(host);
        builder.seal_block(host);
        let host_status = builder.ins().iconst(types::I32, STATUS_HOST);
        builder.ins().return_(&[host_status]);

        builder.switch_to_block(kinds);
        builder.seal_block(kinds);
        self.fault_record(&mut builder, &windows);
        let refused_pc = builder.block_params(kinds)[0];
        builder.ins().store(
            context_flags(),
            refused_pc,
            windows.registers,
            FAULT_PC_OFFSET,
        );
        let refused_kind = builder.block_params(kinds)[1];
        builder.ins().store(
            context_flags(),
            refused_kind,
            windows.registers,
            FAULT_KIND_OFFSET,
        );
        let kind_status = builder.ins().iconst(types::I32, STATUS_KIND);
        builder.ins().return_(&[kind_status]);

        builder.seal_all_blocks();
        builder.finalize();
        Ok((function, called, addressed))
    }

    /// Lowers one decoded instruction, reporting whether it ended its block.
    fn instruction(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        blocks: &[Option<Block>],
        exits: Exits,
        called: &mut Vec<u32>,
        addressed: &mut Vec<u32>,
        position: usize,
        instruction: &Instruction,
    ) -> Result<bool> {
        let Exits { fault, host, kinds } = exits;
        let regs = instruction.regs;
        let pc = instruction.pc;
        match instruction.opcode {
            Opcode::Nop => Ok(false),
            // `machine::control::execute` ends the entered call only through
            // the absent link register. Any other value names the caller that
            // placed it, which resumes rather than ends, and the counted
            // depth falls by one on the way out.
            Opcode::Ret => {
                let link = field(builder, windows.registers, LR_OFFSET);
                let leaving = builder.ins().icmp_imm(
                    IntCC::Equal,
                    link,
                    LINK_REGISTER_SENTINEL,
                );
                let ending = builder.create_block();
                let resuming = builder.create_block();
                builder.ins().brif(leaving, ending, &[], resuming, &[]);

                builder.switch_to_block(ending);
                builder.seal_block(ending);
                // `enter` reads the result out of the integer bank after
                // this status, so the file has to agree with the variables.
                spill(builder, windows);
                let ok = builder.ins().iconst(types::I32, STATUS_OK);
                builder.ins().return_(&[ok]);

                builder.switch_to_block(resuming);
                builder.seal_block(resuming);
                let depth =
                    field(builder, windows.registers, CALL_DEPTH_OFFSET);
                // `saturating_sub(1)`, which is what the switch loop spells.
                let empty = builder.ins().icmp_imm(IntCC::Equal, depth, 0);
                let lowered = builder.ins().iadd_imm(depth, -1);
                let floor = builder.ins().iconst(types::I64, 0);
                let left = builder.ins().select(empty, floor, lowered);
                builder.ins().store(
                    context_flags(),
                    left,
                    windows.registers,
                    CALL_DEPTH_OFFSET,
                );
                // The caller this resumes reads the file back into its own
                // variables the moment its call returns.
                spill(builder, windows);
                let returned =
                    builder.ins().iconst(types::I32, STATUS_RETURN);
                builder.ins().return_(&[returned]);
                Ok(true)
            }
            Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4 => {
                self.call(builder, windows, kinds, called, instruction)
            }
            Opcode::PushFrame => {
                let link = field(builder, windows.registers, LR_OFFSET);
                self.push(builder, windows, fault, kinds, link, pc)?;
                let frame = field(builder, windows.registers, FP_OFFSET);
                self.push(builder, windows, fault, kinds, frame, pc)?;
                let sp = get(builder, windows, STACK_POINTER);
                builder.ins().store(
                    context_flags(),
                    sp,
                    windows.registers,
                    FP_OFFSET,
                );
                Ok(false)
            }
            Opcode::PopFrame => {
                self.pop_frame(builder, windows, fault, kinds, pc)?;
                Ok(false)
            }
            Opcode::PushFrameSave => {
                self.push_frame_save(builder, windows, fault, kinds, instruction)
            }
            Opcode::PopFrameRestore => {
                self.pop_frame_restore(
                    builder,
                    windows,
                    fault,
                    kinds,
                    instruction,
                )
            }
            // Both spell one guarded move of the stack pointer, in opposite
            // directions, and `checked_sub`/`checked_add` refuse a move that
            // wrapped before the window test ever sees it.
            Opcode::StackAlloc32 | Opcode::StackFree32 => {
                let sp = get(builder, windows, STACK_POINTER);
                let amount = i64::from(instruction.aux);
                let (moved, ordered) =
                    if instruction.opcode == Opcode::StackAlloc32 {
                        let moved = builder.ins().iadd_imm(sp, -amount);
                        let ordered = builder.ins().icmp(
                            IntCC::UnsignedLessThanOrEqual,
                            moved,
                            sp,
                        );
                        (moved, ordered)
                    } else {
                        let moved = builder.ins().iadd_imm(sp, amount);
                        let ordered = builder.ins().icmp(
                            IntCC::UnsignedGreaterThanOrEqual,
                            moved,
                            sp,
                        );
                        (moved, ordered)
                    };
                admit(
                    builder,
                    kinds,
                    ordered,
                    ErrorKind::MemoryOutOfBounds,
                    pc,
                );
                set_stack_pointer(builder, windows, kinds, moved, pc);
                Ok(false)
            }
            // `machine::arithmetic::extended` answers secondary index zero
            // with `ErrorKind::Trap` at the instruction's own program
            // counter, so both are reported rather than folded into the
            // memory refusal beside them.
            Opcode::Trap => {
                fault_pc(builder, windows, instruction.pc);
                let status = builder.ins().iconst(types::I32, STATUS_TRAP);
                builder.ins().return_(&[status]);
                Ok(true)
            }
            // Everything the switch loop decides at run time about a host
            // operation -- which operation, whether the provider implements
            // it, how many arguments it takes and at what widths -- is fixed
            // by `aux` and the descriptor, so it is decided here instead. An
            // operation this provider cannot serve is refused at compile time
            // rather than dispatched and rejected on every call.
            Opcode::CallIndirectHost => {
                self.host_call(builder, windows, host, instruction)
            }
            // An indirect call names its callee by a program counter held
            // in a register, so the callee is a run-time answer where a
            // direct call's is a compile-time one. `machine::control` maps
            // that counter through `Program::index_of` and refuses a counter
            // that names no instruction; here the same counter is resolved
            // against a sorted index of record entries, and a counter naming
            // anything else is refused the same way. No argument moves: the
            // switch loop's `call_indirect` moves none either.
            Opcode::CallIndirect => {
                self.enter(builder, windows, kinds, instruction);
                let wanted = get32(builder, windows, regs[0]);
                let wanted = builder.ins().uextend(types::I64, wanted);
                let index = builder
                    .ins()
                    .iconst(types::I64, self.shims.index as u64 as i64);
                let count = builder
                    .ins()
                    .iconst(types::I64, self.shims.index_len as i64);
                let shim = builder
                    .ins()
                    .iconst(types::I64, indirect_shim as *const () as i64);
                let reference =
                    builder.import_signature(indirect_signature(
                        builder.func.signature.call_conv,
                    ));
                let call = builder.ins().call_indirect(
                    reference,
                    shim,
                    &[index, count, wanted],
                );
                let slot = builder.inst_results(call)[0];
                let named =
                    builder.ins().icmp_imm(IntCC::NotEqual, slot, -1);
                admit(builder, kinds, named, ErrorKind::InvalidModule, pc);
                let offset = builder.ins().imul_imm(slot, 8);
                let base = builder
                    .ins()
                    .iconst(types::I64, self.shims.table as u64 as i64);
                let address = builder.ins().iadd(base, offset);
                let target =
                    builder.ins().load(types::I64, table_flags(), address, 0);
                // A callee this preparation never compiled leaves its slot
                // empty. Calling through it would enter address zero, so the
                // call is refused instead -- which is what an indirect call
                // into a record carrying an unlowered opcode has to do.
                let compiled =
                    builder.ins().icmp_imm(IntCC::NotEqual, target, 0);
                admit(
                    builder,
                    kinds,
                    compiled,
                    ErrorKind::LaneUnavailable,
                    pc,
                );
                self.resume(builder, windows, kinds, target, instruction);
                Ok(false)
            }
            Opcode::Jump => {
                let target = self.block(blocks, instruction, position, true)?;
                builder.ins().jump(target, &[]);
                Ok(true)
            }
            Opcode::BrIf | Opcode::BrIfNot => {
                let target = self.block(blocks, instruction, position, true)?;
                let taken = get32(builder, windows, regs[0]);
                let next = self.block(blocks, instruction, position, false)?;
                let (then, other) = if instruction.opcode == Opcode::BrIf {
                    (target, next)
                } else {
                    (next, target)
                };
                builder.ins().brif(taken, then, &[], other, &[]);
                Ok(true)
            }
            // A jump table names its arms as program-wide indices in
            // `targets` rather than through the single `target_index` every
            // other transfer carries, and `machine::control` clamps an index
            // past the last arm to that arm instead of falling through. CLIF
            // sends an index it cannot place to the table's default block, so
            // the last arm is named there as well as in the table and the two
            // lanes land in the same place for every index.
            Opcode::BrTable32 => {
                let index = get32(builder, windows, regs[0]);
                let mut arms = Vec::new();
                arms.try_reserve_exact(instruction.targets.len())
                    .map_err(|_| refused(self.record, pc))?;
                for target in &instruction.targets {
                    let local = self.local(*target, pc)?;
                    let block = blocks
                        .get(local)
                        .copied()
                        .flatten()
                        .ok_or_else(|| refused(self.record, pc))?;
                    arms.push(builder.func.dfg.block_call(block, &[]));
                }
                // The default names the same block as the last arm but must
                // be its own `BlockCall`: a copy of the arm's handle shares
                // that arm's argument list, and every branch naming a block
                // is appended to once when a block parameter appears there,
                // so one handle standing in two slots would collect two
                // arguments for one parameter.
                let last = *instruction
                    .targets
                    .last()
                    .ok_or_else(|| refused(self.record, pc))?;
                let local = self.local(last, pc)?;
                let block = blocks
                    .get(local)
                    .copied()
                    .flatten()
                    .ok_or_else(|| refused(self.record, pc))?;
                let default = builder.func.dfg.block_call(block, &[]);
                let table = builder
                    .create_jump_table(JumpTableData::new(default, &arms));
                builder.ins().br_table(index, table);
                Ok(true)
            }
            // The comparing branches are one construction, not fifty-two:
            // `machine::control::branch_register` and `branch_immediate`
            // decide width, signedness, comparison and -- for the immediate
            // forms -- how the immediate is extended, all from the opcode's
            // own ordinal. Every one of those is known here, so the emitted
            // body is one compare and one branch with no dispatch left in it.
            _ if comparing_branch(instruction.opcode) => {
                let taken = compare(builder, windows, instruction)
                    .ok_or_else(|| refused(self.record, pc))?;
                let target = self.block(blocks, instruction, position, true)?;
                let next = self.block(blocks, instruction, position, false)?;
                builder.ins().brif(taken, target, &[], next, &[]);
                Ok(true)
            }
            // `machine::float` moves a whole slot: an `f32` occupies a
            // slot's low half, so a move that narrowed to 32 bits would drop
            // the half a double-precision value keeps.
            Opcode::Fmov => {
                let value = get_float(builder, windows, regs[1]);
                set_float(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xmov => {
                let value = get(builder, windows, regs[1]);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xzero | Opcode::Xone => {
                let value = builder.ins().iconst(
                    types::I64,
                    i64::from(instruction.opcode == Opcode::Xone),
                );
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xconst8
            | Opcode::Xconst16
            | Opcode::Xconst32
            | Opcode::Xconst64 => {
                let value =
                    builder.ins().iconst(types::I64, instruction.immediate);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // `Zext32` is the single most frequent opcode both measured
            // guests carry, and it is exactly a 32-bit truncation followed by
            // a zero extension back to the file's width.
            Opcode::Zext8 | Opcode::Zext16 | Opcode::Zext32 => {
                let bits = match instruction.opcode {
                    Opcode::Zext8 => 8,
                    Opcode::Zext16 => 16,
                    _ => 32,
                };
                let source = get(builder, windows, regs[1]);
                let mask = builder
                    .ins()
                    .iconst(types::I64, mask_for(bits));
                let value = builder.ins().band(source, mask);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Sext8 | Opcode::Sext16 | Opcode::Sext32 => {
                let bits = match instruction.opcode {
                    Opcode::Sext8 => 8,
                    Opcode::Sext16 => 16,
                    _ => 32,
                };
                let source = get(builder, windows, regs[1]);
                let shift = builder.ins().iconst(types::I64, 64 - bits);
                let up = builder.ins().ishl(source, shift);
                let value = builder.ins().sshr(up, shift);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xadd32 | Opcode::Xsub32 | Opcode::XMul32 => {
                let lhs = get32(builder, windows, regs[1]);
                let rhs = get32(builder, windows, regs[2]);
                let value = match instruction.opcode {
                    Opcode::Xadd32 => builder.ins().iadd(lhs, rhs),
                    Opcode::Xsub32 => builder.ins().isub(lhs, rhs),
                    _ => builder.ins().imul(lhs, rhs),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xadd64 | Opcode::Xsub64 | Opcode::XMul64 => {
                let lhs = get(builder, windows, regs[1]);
                let rhs = get(builder, windows, regs[2]);
                let value = match instruction.opcode {
                    Opcode::Xadd64 => builder.ins().iadd(lhs, rhs),
                    Opcode::Xsub64 => builder.ins().isub(lhs, rhs),
                    _ => builder.ins().imul(lhs, rhs),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // The two spellings read their addend from different fields:
            // `TwoRegistersU8` decodes into `immediate`, `TwoRegistersU32`
            // into `aux`. Reading one field for both silently adds zero.
            Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
                let addend = if instruction.opcode == Opcode::Xadd32U8 {
                    instruction.immediate
                } else {
                    i64::from(instruction.aux)
                };
                let lhs = get32(builder, windows, regs[1]);
                let rhs = builder.ins().iconst(types::I32, addend as u32 as i64);
                let value = builder.ins().iadd(lhs, rhs);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::XBand64 | Opcode::XBor64 | Opcode::XBxor64 => {
                let lhs = get(builder, windows, regs[1]);
                let rhs = get(builder, windows, regs[2]);
                let value = match instruction.opcode {
                    Opcode::XBand64 => builder.ins().band(lhs, rhs),
                    Opcode::XBor64 => builder.ins().bor(lhs, rhs),
                    _ => builder.ins().bxor(lhs, rhs),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // `machine::arithmetic` reads these from `regs[1]` alone and
            // writes the count back. The 32-bit spellings go through `set32`,
            // so the destination keeps its upper half, and the counts they
            // produce are counts over 32 bits: a lane that counted the whole
            // register would answer 32 more leading zeros than the switch
            // loop for every value whose high half is empty.
            // `machine::state::address` keeps the linked address the
            // relocation wrote rather than the fetch index a transfer uses,
            // and refuses the module where it does not fit a program counter.
            // Both are decided by one immediate, so both are decided here.
            Opcode::Xpcadd => {
                match u32::try_from(instruction.immediate) {
                    Ok(address) => {
                        // This is the only way a record's entry reaches a
                        // register, so it is also the only place an indirect
                        // call's possible callees can be enumerated. The
                        // address may name data instead, and a datum that
                        // happens to equal an entry only adds a record that
                        // is compiled on the tolerant footing below.
                        if let Some(record) = self.program.record_at(address) {
                            addressed.push(record);
                        }
                        let value = builder
                            .ins()
                            .iconst(types::I64, i64::from(address));
                        set(builder, windows, regs[0], value);
                        Ok(false)
                    }
                    Err(_) => {
                        refuse(builder, kinds, ErrorKind::InvalidModule, pc);
                        Ok(true)
                    }
                }
            }
            Opcode::XmovFp | Opcode::XmovLr => {
                let offset = if instruction.opcode == Opcode::XmovFp {
                    FP_OFFSET
                } else {
                    LR_OFFSET
                };
                let value = field(builder, windows.registers, offset);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Bswap32 => {
                let source = get32(builder, windows, regs[1]);
                let value = builder.ins().bswap(source);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Bswap64 => {
                let source = get(builder, windows, regs[1]);
                let value = builder.ins().bswap(source);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xctz32 | Opcode::Xclz32 | Opcode::Xpopcnt32 => {
                let source = get32(builder, windows, regs[1]);
                let value = match instruction.opcode {
                    Opcode::Xctz32 => builder.ins().ctz(source),
                    Opcode::Xclz32 => builder.ins().clz(source),
                    _ => builder.ins().popcnt(source),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xctz64 | Opcode::Xclz64 | Opcode::Xpopcnt64 => {
                let source = get(builder, windows, regs[1]);
                let value = match instruction.opcode {
                    Opcode::Xctz64 => builder.ins().ctz(source),
                    Opcode::Xclz64 => builder.ins().clz(source),
                    _ => builder.ins().popcnt(source),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // `machine::arithmetic` negates the source alone and writes
            // the result back at the destination's width, so the 32-bit
            // spelling goes through `set32` and leaves the upper half of its
            // destination as it found it.
            Opcode::Xneg32 => {
                let source = get32(builder, windows, regs[1]);
                let value = builder.ins().ineg(source);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xneg64 => {
                let source = get(builder, windows, regs[1]);
                let value = builder.ins().ineg(source);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::XBand32 | Opcode::XBor32 | Opcode::XBxor32 => {
                let lhs = get32(builder, windows, regs[1]);
                let rhs = get32(builder, windows, regs[2]);
                let value = match instruction.opcode {
                    Opcode::XBand32 => builder.ins().band(lhs, rhs),
                    Opcode::XBor32 => builder.ins().bor(lhs, rhs),
                    _ => builder.ins().bxor(lhs, rhs),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            // The immediate bitwise forms differ in three places at once:
            // which field the operand decodes into, whether it is sign
            // extended, and the width the result is written back at.
            // `machine::arithmetic` reads `immediate` for every `S8`
            // spelling and `aux` for every `S32` one, and sign-extends `aux`
            // only at the wider width -- a 32-bit `S32` operand is used as
            // the unsigned word it decoded as, so extending it here would
            // change nothing, while failing to extend the 64-bit one clears
            // the whole upper half the switch loop sets.
            Opcode::Xband32S8
            | Opcode::Xbor32S8
            | Opcode::Xbxor32S8
            | Opcode::Xband32S32
            | Opcode::Xbor32S32
            | Opcode::Xbxor32S32 => {
                let operand = match instruction.opcode {
                    Opcode::Xband32S8
                    | Opcode::Xbor32S8
                    | Opcode::Xbxor32S8 => instruction.immediate as i32 as u32,
                    _ => instruction.aux,
                };
                let lhs = get32(builder, windows, regs[1]);
                let rhs = builder.ins().iconst(types::I32, i64::from(operand));
                let value = match instruction.opcode {
                    Opcode::Xband32S8 | Opcode::Xband32S32 => {
                        builder.ins().band(lhs, rhs)
                    }
                    Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
                        builder.ins().bor(lhs, rhs)
                    }
                    _ => builder.ins().bxor(lhs, rhs),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xband64S8
            | Opcode::Xbor64S8
            | Opcode::Xbxor64S8
            | Opcode::Xband64S32
            | Opcode::Xbor64S32
            | Opcode::Xbxor64S32 => {
                let operand = match instruction.opcode {
                    Opcode::Xband64S8
                    | Opcode::Xbor64S8
                    | Opcode::Xbxor64S8 => instruction.immediate,
                    _ => i64::from(instruction.aux as i32),
                };
                let lhs = get(builder, windows, regs[1]);
                let rhs = builder.ins().iconst(types::I64, operand);
                let value = match instruction.opcode {
                    Opcode::Xband64S8 | Opcode::Xband64S32 => {
                        builder.ins().band(lhs, rhs)
                    }
                    Opcode::Xbor64S8 | Opcode::Xbor64S32 => {
                        builder.ins().bor(lhs, rhs)
                    }
                    _ => builder.ins().bxor(lhs, rhs),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::XBnot32 => {
                let source = get32(builder, windows, regs[1]);
                let value = builder.ins().bnot(source);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::XBnot64 => {
                let source = get(builder, windows, regs[1]);
                let value = builder.ins().bnot(source);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // Shifts and rotates take their amount from a register at the
            // register spellings and from the instruction's own six bits at
            // the `U6` ones, where `regs[2]` is the amount itself rather
            // than a register number. `machine::arithmetic` reads the amount
            // as a 32-bit word at both widths and lets `wrapping_shl` mask
            // it by the width less one; CLIF masks a shift amount the same
            // way, so the amount is handed over unmasked at both widths.
            Opcode::Xshl32
            | Opcode::Xshr32S
            | Opcode::Xshr32U
            | Opcode::Xrotl32
            | Opcode::Xrotr32
            | Opcode::Xshl32U6
            | Opcode::Xshr32SU6
            | Opcode::Xshr32UU6 => {
                let lhs = get32(builder, windows, regs[1]);
                let amount = match instruction.opcode {
                    Opcode::Xshl32U6
                    | Opcode::Xshr32SU6
                    | Opcode::Xshr32UU6 => {
                        builder.ins().iconst(types::I32, i64::from(regs[2]))
                    }
                    _ => get32(builder, windows, regs[2]),
                };
                let value = match instruction.opcode {
                    Opcode::Xshl32 | Opcode::Xshl32U6 => {
                        builder.ins().ishl(lhs, amount)
                    }
                    Opcode::Xshr32S | Opcode::Xshr32SU6 => {
                        builder.ins().sshr(lhs, amount)
                    }
                    Opcode::Xshr32U | Opcode::Xshr32UU6 => {
                        builder.ins().ushr(lhs, amount)
                    }
                    Opcode::Xrotl32 => builder.ins().rotl(lhs, amount),
                    _ => builder.ins().rotr(lhs, amount),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xshl64
            | Opcode::Xshr64S
            | Opcode::Xshr64U
            | Opcode::Xrotl64
            | Opcode::Xrotr64
            | Opcode::Xshl64U6
            | Opcode::Xshr64SU6
            | Opcode::Xshr64UU6 => {
                let lhs = get(builder, windows, regs[1]);
                let amount = match instruction.opcode {
                    Opcode::Xshl64U6
                    | Opcode::Xshr64SU6
                    | Opcode::Xshr64UU6 => {
                        builder.ins().iconst(types::I64, i64::from(regs[2]))
                    }
                    // The switch loop reads the amount register at 32 bits
                    // even for a 64-bit shift, and narrowing here would
                    // change nothing: only the low six bits survive either
                    // mask, and those are the bits both readings share. The
                    // whole register is taken because it is the cheaper of
                    // two readings that cannot be told apart.
                    _ => get(builder, windows, regs[2]),
                };
                let value = match instruction.opcode {
                    Opcode::Xshl64 | Opcode::Xshl64U6 => {
                        builder.ins().ishl(lhs, amount)
                    }
                    Opcode::Xshr64S | Opcode::Xshr64SU6 => {
                        builder.ins().sshr(lhs, amount)
                    }
                    Opcode::Xshr64U | Opcode::Xshr64UU6 => {
                        builder.ins().ushr(lhs, amount)
                    }
                    Opcode::Xrotl64 => builder.ins().rotl(lhs, amount),
                    _ => builder.ins().rotr(lhs, amount),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // The twelve comparing opcodes answer a 32-bit truth value
            // rather than branching, so they are one compare and one
            // extension. The ordinal decides the width and the relation, and
            // both are known here.
            Opcode::Xeq64
            | Opcode::Xneq64
            | Opcode::Xslt64
            | Opcode::Xslteq64
            | Opcode::Xult64
            | Opcode::Xulteq64
            | Opcode::Xeq32
            | Opcode::Xneq32
            | Opcode::Xslt32
            | Opcode::Xslteq32
            | Opcode::Xult32
            | Opcode::Xulteq32 => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::Xeq64
                        | Opcode::Xneq64
                        | Opcode::Xslt64
                        | Opcode::Xslteq64
                        | Opcode::Xult64
                        | Opcode::Xulteq64
                );
                let (lhs, rhs) = if wide {
                    (
                        get(builder, windows, regs[1]),
                        get(builder, windows, regs[2]),
                    )
                } else {
                    (
                        get32(builder, windows, regs[1]),
                        get32(builder, windows, regs[2]),
                    )
                };
                let condition = match instruction.opcode {
                    Opcode::Xeq64 | Opcode::Xeq32 => IntCC::Equal,
                    Opcode::Xneq64 | Opcode::Xneq32 => IntCC::NotEqual,
                    Opcode::Xslt64 | Opcode::Xslt32 => IntCC::SignedLessThan,
                    Opcode::Xslteq64 | Opcode::Xslteq32 => {
                        IntCC::SignedLessThanOrEqual
                    }
                    Opcode::Xult64 | Opcode::Xult32 => {
                        IntCC::UnsignedLessThan
                    }
                    _ => IntCC::UnsignedLessThanOrEqual,
                };
                let flag = builder.ins().icmp(condition, lhs, rhs);
                let value = builder.ins().uextend(types::I32, flag);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            // The immediate add, subtract and multiply forms. The three
            // fields differ the same way they do for the bitwise family:
            // `TwoRegistersU8` and `TwoRegistersI8` decode into `immediate`
            // and `TwoRegistersU32` into `aux`, and `machine::arithmetic`
            // zero-extends the addend and the subtrahend while it
            // sign-extends the multiplier.
            Opcode::Xadd64U8
            | Opcode::Xadd64U32
            | Opcode::Xsub64U8
            | Opcode::Xsub64U32
            | Opcode::Xmul64S8
            | Opcode::Xmul64S32 => {
                let operand = match instruction.opcode {
                    Opcode::Xadd64U8
                    | Opcode::Xsub64U8
                    | Opcode::Xmul64S8 => instruction.immediate,
                    Opcode::Xmul64S32 => i64::from(instruction.aux as i32),
                    _ => i64::from(instruction.aux),
                };
                let lhs = get(builder, windows, regs[1]);
                let rhs = builder.ins().iconst(types::I64, operand);
                let value = match instruction.opcode {
                    Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
                        builder.ins().iadd(lhs, rhs)
                    }
                    Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
                        builder.ins().isub(lhs, rhs)
                    }
                    _ => builder.ins().imul(lhs, rhs),
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xsub32U8
            | Opcode::Xsub32U32
            | Opcode::Xmul32S8
            | Opcode::Xmul32S32 => {
                let operand = match instruction.opcode {
                    Opcode::Xsub32U8 | Opcode::Xmul32S8 => {
                        instruction.immediate as i32 as u32
                    }
                    _ => instruction.aux,
                };
                let lhs = get32(builder, windows, regs[1]);
                let rhs = builder.ins().iconst(types::I32, i64::from(operand));
                let value = match instruction.opcode {
                    Opcode::Xsub32U8 | Opcode::Xsub32U32 => {
                        builder.ins().isub(lhs, rhs)
                    }
                    _ => builder.ins().imul(lhs, rhs),
                };
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            // `Xmadd` multiplies and accumulates in one record, and the
            // accumulator is the fourth register the `FourRegisters` layout
            // frames rather than the destination.
            Opcode::Xmadd32 => {
                let lhs = get32(builder, windows, regs[1]);
                let rhs = get32(builder, windows, regs[2]);
                let addend = get32(builder, windows, regs[3]);
                let product = builder.ins().imul(lhs, rhs);
                let value = builder.ins().iadd(product, addend);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Xmadd64 => {
                let lhs = get(builder, windows, regs[1]);
                let rhs = get(builder, windows, regs[2]);
                let addend = get(builder, windows, regs[3]);
                let product = builder.ins().imul(lhs, rhs);
                let value = builder.ins().iadd(product, addend);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // Division and remainder are the only arithmetic that can fail,
            // and they fail in two different ways: a zero divisor at every
            // spelling, and a signed quotient that has no representation at
            // the signed ones. `machine::arithmetic` answers zero for the
            // signed remainder of that same pair rather than failing, so the
            // guard here is on the quotient alone.
            Opcode::XDiv32S
            | Opcode::XDiv32U
            | Opcode::XRem32S
            | Opcode::XRem32U
            | Opcode::XDiv64S
            | Opcode::XDiv64U
            | Opcode::XRem64S
            | Opcode::XRem64U => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::XDiv64S
                        | Opcode::XDiv64U
                        | Opcode::XRem64S
                        | Opcode::XRem64U
                );
                let signed = matches!(
                    instruction.opcode,
                    Opcode::XDiv32S
                        | Opcode::XRem32S
                        | Opcode::XDiv64S
                        | Opcode::XRem64S
                );
                let quotient = matches!(
                    instruction.opcode,
                    Opcode::XDiv32S
                        | Opcode::XDiv32U
                        | Opcode::XDiv64S
                        | Opcode::XDiv64U
                );
                let (lhs, rhs) = if wide {
                    (
                        get(builder, windows, regs[1]),
                        get(builder, windows, regs[2]),
                    )
                } else {
                    (
                        get32(builder, windows, regs[1]),
                        get32(builder, windows, regs[2]),
                    )
                };
                let nonzero =
                    builder.ins().icmp_imm(IntCC::NotEqual, rhs, 0);
                admit(builder, kinds, nonzero, ErrorKind::DivisionByZero, pc);
                // `-1` is the only divisor a signed quotient can overflow
                // on, and only against the one dividend that has no positive
                // counterpart. Testing the pair is what separates the
                // overflow the switch loop reports from the trap the machine
                // instruction would raise on its own.
                let value = if signed && quotient {
                    let floor = if wide {
                        i64::MIN
                    } else {
                        i64::from(i32::MIN)
                    };
                    let extreme =
                        builder.ins().icmp_imm(IntCC::Equal, lhs, floor);
                    let negative =
                        builder.ins().icmp_imm(IntCC::Equal, rhs, -1);
                    let overflowing = builder.ins().band(extreme, negative);
                    let admitted = builder
                        .ins()
                        .icmp_imm(IntCC::Equal, overflowing, 0);
                    admit(
                        builder,
                        kinds,
                        admitted,
                        ErrorKind::NumericOverflow,
                        pc,
                    );
                    builder.ins().sdiv(lhs, rhs)
                } else if quotient {
                    builder.ins().udiv(lhs, rhs)
                } else if signed {
                    // The one pair the switch loop answers zero for is the
                    // pair `srem` is undefined on, so it is selected around
                    // rather than reached.
                    let negative =
                        builder.ins().icmp_imm(IntCC::Equal, rhs, -1);
                    let one = builder.ins().iconst(
                        if wide { types::I64 } else { types::I32 },
                        1,
                    );
                    let divisor = builder.ins().select(negative, one, rhs);
                    let remainder = builder.ins().srem(lhs, divisor);
                    let zero = builder.ins().iconst(
                        if wide { types::I64 } else { types::I32 },
                        0,
                    );
                    builder.ins().select(negative, zero, remainder)
                } else {
                    builder.ins().urem(lhs, rhs)
                };
                if wide {
                    set(builder, windows, regs[0], value);
                } else {
                    set32(builder, windows, regs[0], value);
                }
                Ok(false)
            }
            // The high half of a full 64x64 product, which CLIF names
            // directly rather than through the 128-bit multiply
            // `machine::arithmetic` writes it as.
            Opcode::XMulHi64S | Opcode::XMulHi64U => {
                let lhs = get(builder, windows, regs[1]);
                let rhs = get(builder, windows, regs[2]);
                let value = if instruction.opcode == Opcode::XMulHi64S {
                    builder.ins().smulhi(lhs, rhs)
                } else {
                    builder.ins().umulhi(lhs, rhs)
                };
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            // A widening multiply is that same high half beside the ordinary
            // low one, so it is two instructions rather than a 128-bit
            // product that would have to be split again.
            Opcode::Xwidemul64S | Opcode::Xwidemul64U => {
                let lhs = get(builder, windows, regs[2]);
                let rhs = get(builder, windows, regs[3]);
                let low = builder.ins().imul(lhs, rhs);
                let high = if instruction.opcode == Opcode::Xwidemul64S {
                    builder.ins().smulhi(lhs, rhs)
                } else {
                    builder.ins().umulhi(lhs, rhs)
                };
                // `set128` writes the low half first, so a body naming one
                // register for both halves keeps the high one. Both values
                // are computed before either is written, for the same reason
                // a call snapshots its arguments.
                set(builder, windows, regs[0], low);
                set(builder, windows, regs[1], high);
                Ok(false)
            }
            // The 128-bit sum and difference across a register pair. The
            // carry out of the low half is exactly the comparison that says
            // the sum wrapped, and the borrow is the comparison that says the
            // difference would have.
            Opcode::Xadd128 | Opcode::Xsub128 => {
                let lhs_low = get(builder, windows, regs[2]);
                let lhs_high = get(builder, windows, regs[3]);
                let rhs_low = get(builder, windows, regs[4]);
                let rhs_high = get(builder, windows, regs[5]);
                let (low, high) = if instruction.opcode == Opcode::Xadd128 {
                    let low = builder.ins().iadd(lhs_low, rhs_low);
                    let carried = builder.ins().icmp(
                        IntCC::UnsignedLessThan,
                        low,
                        lhs_low,
                    );
                    let carry = builder.ins().uextend(types::I64, carried);
                    let high = builder.ins().iadd(lhs_high, rhs_high);
                    (low, builder.ins().iadd(high, carry))
                } else {
                    let low = builder.ins().isub(lhs_low, rhs_low);
                    let borrowed = builder.ins().icmp(
                        IntCC::UnsignedLessThan,
                        lhs_low,
                        rhs_low,
                    );
                    let borrow = builder.ins().uextend(types::I64, borrowed);
                    let high = builder.ins().isub(lhs_high, rhs_high);
                    (low, builder.ins().isub(high, borrow))
                };
                set(builder, windows, regs[0], low);
                set(builder, windows, regs[1], high);
                Ok(false)
            }
            Opcode::Xmin32U
            | Opcode::Xmin32S
            | Opcode::Xmax32U
            | Opcode::Xmax32S
            | Opcode::Xmin64U
            | Opcode::Xmin64S
            | Opcode::Xmax64U
            | Opcode::Xmax64S => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::Xmin64U
                        | Opcode::Xmin64S
                        | Opcode::Xmax64U
                        | Opcode::Xmax64S
                );
                let (lhs, rhs) = if wide {
                    (
                        get(builder, windows, regs[1]),
                        get(builder, windows, regs[2]),
                    )
                } else {
                    (
                        get32(builder, windows, regs[1]),
                        get32(builder, windows, regs[2]),
                    )
                };
                let value = match instruction.opcode {
                    Opcode::Xmin32U | Opcode::Xmin64U => {
                        builder.ins().umin(lhs, rhs)
                    }
                    Opcode::Xmin32S | Opcode::Xmin64S => {
                        builder.ins().smin(lhs, rhs)
                    }
                    Opcode::Xmax32U | Opcode::Xmax64U => {
                        builder.ins().umax(lhs, rhs)
                    }
                    _ => builder.ins().smax(lhs, rhs),
                };
                if wide {
                    set(builder, windows, regs[0], value);
                } else {
                    set32(builder, windows, regs[0], value);
                }
                Ok(false)
            }
            // Both selects test their condition register at 32 bits, the
            // wider one included: a condition whose only set bits sit above
            // bit 31 is false to the switch loop.
            Opcode::XSelect32 | Opcode::XSelect64 => {
                let condition = get32(builder, windows, regs[1]);
                let taken =
                    builder.ins().icmp_imm(IntCC::NotEqual, condition, 0);
                if instruction.opcode == Opcode::XSelect32 {
                    let left = get32(builder, windows, regs[2]);
                    let right = get32(builder, windows, regs[3]);
                    let value = builder.ins().select(taken, left, right);
                    set32(builder, windows, regs[0], value);
                } else {
                    let left = get(builder, windows, regs[2]);
                    let right = get(builder, windows, regs[3]);
                    let value = builder.ins().select(taken, left, right);
                    set(builder, windows, regs[0], value);
                }
                Ok(false)
            }
            // A bitcast moves a value between the two banks and changes no
            // bit of it. The narrow spellings name a slot's low half at both
            // ends, which is where `machine::state` keeps a single-precision
            // value, so each one is a load and a store at its own width and
            // the half above a narrow write is left as it was found.
            Opcode::BitcastIntFromFloat32 => {
                let value = float_slot(builder, windows, regs[1], types::I32);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::BitcastIntFromFloat64 => {
                let value = get_float(builder, windows, regs[1]);
                set(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::BitcastFloatFromInt32 => {
                let value = get32(builder, windows, regs[1]);
                set_float_slot(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::BitcastFloatFromInt64 => {
                let value = get(builder, windows, regs[1]);
                set_float(builder, windows, regs[0], value);
                Ok(false)
            }
            // The two float constants read different fields, exactly as the
            // integer immediate forms do: `RegisterU32` decodes into `aux`
            // and `RegisterI64` into `immediate`.
            Opcode::FConst32 => {
                let value = builder
                    .ins()
                    .iconst(types::I32, i64::from(instruction.aux));
                set_float_slot(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::FConst64 => {
                let value =
                    builder.ins().iconst(types::I64, instruction.immediate);
                set_float(builder, windows, regs[0], value);
                Ok(false)
            }
            // The eight float comparisons answer a 32-bit truth value in the
            // integer bank. `machine::float` compares through `PartialOrd`,
            // where an unordered pair is unequal and neither below nor at
            // its partner, and CLIF spells those four the same way: only
            // `NotEqual` admits the unordered case.
            Opcode::Feq32
            | Opcode::Fneq32
            | Opcode::Flt32
            | Opcode::Flteq32
            | Opcode::Feq64
            | Opcode::Fneq64
            | Opcode::Flt64
            | Opcode::Flteq64 => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::Feq64
                        | Opcode::Fneq64
                        | Opcode::Flt64
                        | Opcode::Flteq64
                );
                let ty = if wide { types::F64 } else { types::F32 };
                let lhs = float_slot(builder, windows, regs[1], ty);
                let rhs = float_slot(builder, windows, regs[2], ty);
                let condition = match instruction.opcode {
                    Opcode::Feq32 | Opcode::Feq64 => FloatCC::Equal,
                    Opcode::Fneq32 | Opcode::Fneq64 => FloatCC::NotEqual,
                    Opcode::Flt32 | Opcode::Flt64 => FloatCC::LessThan,
                    _ => FloatCC::LessThanOrEqual,
                };
                let flag = builder.ins().fcmp(condition, lhs, rhs);
                let value = builder.ins().uextend(types::I32, flag);
                set32(builder, windows, regs[0], value);
                Ok(false)
            }
            Opcode::Fneg32
            | Opcode::Fabs32
            | Opcode::Fneg64
            | Opcode::Fabs64 => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::Fneg64 | Opcode::Fabs64
                );
                let ty = if wide { types::F64 } else { types::F32 };
                let source = float_slot(builder, windows, regs[1], ty);
                let value = match instruction.opcode {
                    Opcode::Fneg32 | Opcode::Fneg64 => {
                        builder.ins().fneg(source)
                    }
                    _ => builder.ins().fabs(source),
                };
                set_float_slot(builder, windows, regs[0], value);
                Ok(false)
            }
            // The little-endian float accesses of the `o32` suite.
            // `machine::memory::extend_float` writes a narrow load into a
            // slot's low half and reads a narrow store out of it, so both
            // directions are one access at the named width and neither
            // disturbs the half a double-precision value would occupy.
            Opcode::Fload32LeO32
            | Opcode::Fload64LeO32
            | Opcode::Fstore32LeO32
            | Opcode::Fstore64LeO32 => {
                let wide = matches!(
                    instruction.opcode,
                    Opcode::Fload64LeO32 | Opcode::Fstore64LeO32
                );
                let stores = matches!(
                    instruction.opcode,
                    Opcode::Fstore32LeO32 | Opcode::Fstore64LeO32
                );
                let ty = if wide { types::F64 } else { types::F32 };
                let bytes = if wide { 8 } else { 4 };
                let address = self.address(
                    builder,
                    windows,
                    fault,
                    regs[1],
                    instruction.immediate,
                    bytes,
                    stores,
                    kinds,
                    pc,
                )?;
                if stores {
                    let value = float_slot(builder, windows, regs[0], ty);
                    builder.ins().store(guest_flags(), value, address, 0);
                } else {
                    let value =
                        builder.ins().load(ty, guest_flags(), address, 0);
                    set_float_slot(builder, windows, regs[0], value);
                }
                Ok(false)
            }
            // A fence names no memory, no register and no order of its own:
            // it orders the accesses around it and performs none, so it is
            // the one atomic that reaches no memory at all.
            Opcode::AtomicFence => {
                builder.ins().fence();
                Ok(false)
            }
            // Every other atomic resolves its address the way
            // `machine::memory::atomic` does -- from the *32-bit* half of its
            // base register plus a signed displacement, which is not how the
            // ordinary suites read their base -- and then hands the whole
            // access to the memory that owns the bytes. Indivisibility,
            // natural alignment and the read-only rule are properties of the
            // allocation rather than of the window, so none of them is
            // re-proved inline here.
            _ if instruction.opcode.operand_layout()
                == ::polyasm_format::executable::OperandLayout::Atomic =>
            {
                let operation =
                    ::polyasm_format::executable::AtomicOperation::from_opcode(
                        instruction.opcode,
                    )
                    .ok_or_else(|| refused(self.record, pc))?;
                let spelling =
                    ::polyasm_format::executable::AtomicSpelling::from_opcode(
                        instruction.opcode,
                    )
                    .ok_or_else(|| refused(self.record, pc))?;
                let big = spelling.byte_order()
                    == Some(::polyasm_format::executable::ByteOrder::Big);
                let bytes = spelling.bytes();
                let descriptor = i64::from(operation as u8)
                    | (bytes as i64) << 8
                    | i64::from(big) << 16;

                // `add_signed` computes in `i128` and refuses a sum outside
                // `u64`, so the one direction the constant displacement can
                // leave the range is the one direction tested.
                let base = get32(builder, windows, regs[1]);
                let base = builder.ins().uextend(types::I64, base);
                let address =
                    builder.ins().iadd_imm(base, instruction.immediate);
                let carried = match instruction.immediate.signum() {
                    1 => builder.ins().icmp(
                        IntCC::UnsignedGreaterThanOrEqual,
                        address,
                        base,
                    ),
                    -1 => builder.ins().icmp(
                        IntCC::UnsignedLessThanOrEqual,
                        address,
                        base,
                    ),
                    _ => builder.ins().iconst(types::I8, 1),
                };
                admit(
                    builder,
                    kinds,
                    carried,
                    ErrorKind::MemoryOutOfBounds,
                    pc,
                );

                // The expected and the operand travel in the host-call
                // argument slots, which no atomic and no host call share a
                // moment of: one is not in flight while the other runs.
                let expected = get(builder, windows, regs[0]);
                builder.ins().store(
                    context_flags(),
                    expected,
                    windows.registers,
                    HOSTCALL_ARGS_OFFSET,
                );
                let operand = get(builder, windows, regs[2]);
                builder.ins().store(
                    context_flags(),
                    operand,
                    windows.registers,
                    HOSTCALL_ARGS_OFFSET + 8,
                );

                let reference = builder.import_signature(atomic_signature(
                    builder.func.signature.call_conv,
                ));
                let target = builder
                    .ins()
                    .iconst(types::I64, self.shims.atomic as i64);
                let arguments = [
                    windows.registers,
                    builder.ins().iconst(types::I32, descriptor),
                    address,
                    builder.ins().iconst(types::I32, i64::from(self.record)),
                    builder.ins().iconst(types::I32, i64::from(pc)),
                ];
                let call =
                    builder.ins().call_indirect(reference, target, &arguments);
                let status = builder.inst_results(call)[0];
                let served = builder.create_block();
                builder.ins().brif(status, host, &[], served, &[]);
                builder.switch_to_block(served);
                builder.seal_block(served);

                // Every atomic but the store leaves the value it observed in
                // its destination, zero-extended: sign extension is an
                // ordinary instruction and never part of an atomic.
                if operation.names_destination() {
                    let observed = field(
                        builder,
                        windows.registers,
                        HOSTCALL_RESULT_OFFSET,
                    );
                    set(builder, windows, regs[0], observed);
                }
                Ok(false)
            }
            // The ordinary and based addressing suites are ten opcodes each,
            // and one ordinal decides everything about a member of them:
            // `machine::memory` reads the access width, whether it loads or
            // stores, and how a narrow load reaches its destination's width
            // out of `(primary - 128) % 10` alone. `decode_primary_address`
            // frames the base into `regs[1]` and the data register into
            // `regs[0]` for both directions -- only their wire order differs,
            // so taking `regs[0]` as the base would address a store through
            // the value it is writing.
            _ if displacing(instruction.opcode).is_some() => {
                let (local, based) = displacing(instruction.opcode).unwrap();
                let bytes = ACCESS_BYTES[local as usize];
                // A `z` address refuses a null base before the displacement
                // is even added: that is the addressing mode's own trap
                // rather than a window check, and a base of zero displaced
                // into a window would otherwise be admitted.
                if based {
                    let base = get(builder, windows, regs[1]);
                    let present =
                        builder.ins().icmp_imm(IntCC::NotEqual, base, 0);
                    admit(
                        builder,
                        kinds,
                        present,
                        ErrorKind::MemoryOutOfBounds,
                        pc,
                    );
                }
                let address = self.address(
                    builder,
                    windows,
                    fault,
                    regs[1],
                    instruction.immediate,
                    bytes,
                    local >= 6,
                    kinds,
                    pc,
                )?;
                let width = match bytes {
                    1 => types::I8,
                    2 => types::I16,
                    4 => types::I32,
                    _ => types::I64,
                };
                if local < 6 {
                    let raw =
                        builder.ins().load(width, guest_flags(), address, 0);
                    match local {
                        // The widest load names the whole register.
                        5 => set(builder, windows, regs[0], raw),
                        // The two signed narrow loads reach 32 bits by
                        // repeating their own sign, and the destination keeps
                        // its upper half either way.
                        1 | 3 => {
                            let value =
                                builder.ins().sextend(types::I32, raw);
                            set32(builder, windows, regs[0], value);
                        }
                        4 => set32(builder, windows, regs[0], raw),
                        _ => {
                            let value =
                                builder.ins().uextend(types::I32, raw);
                            set32(builder, windows, regs[0], value);
                        }
                    }
                } else {
                    let value = get(builder, windows, regs[0]);
                    let narrow = if bytes == 8 {
                        value
                    } else {
                        builder.ins().ireduce(width, value)
                    };
                    builder.ins().store(guest_flags(), narrow, address, 0);
                }
                Ok(false)
            }
            // Every remaining opcode still needs its lowering. Refusing by
            // position is what keeps an unlowered guest from running here and
            // reporting its time as this lane's.
            _ => Err(refused(self.record, instruction.pc)),
        }
    }

    /// Records the one record this body was lowered from.
    fn fault_record(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
    ) -> Value {
        let record = builder.ins().iconst(types::I64, i64::from(self.record));
        builder.ins().store(
            context_flags(),
            record,
            windows.registers,
            FAULT_RECORD_OFFSET,
        );
        record
    }

    /// Lowers one direct call into a dispatch through the entry table.
    ///
    /// The callee is a whole other record, so this lane enters it at its own
    /// entry point and lets it return here. The entry table is what makes
    /// that reachable while the callee may still be uncompiled: its slot is
    /// filled before any body runs, so a cycle of mutually recursive records
    /// needs no compilation order.
    ///
    /// The callee is named here at compile time. A later step that plants the
    /// callee's address directly, or inlines it outright, replaces the table
    /// load alone.
    fn call(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        kinds: Block,
        called: &mut Vec<u32>,
        instruction: &Instruction,
    ) -> Result<bool> {
        let pc = instruction.pc;
        let arity = match instruction.opcode {
            Opcode::Call => 0,
            Opcode::Call1 => 1,
            Opcode::Call2 => 2,
            Opcode::Call3 => 3,
            _ => 4,
        };
        // A call that lands anywhere but a record's first instruction is not
        // an entry this lane can reach, so it is refused by position.
        let record = self
            .program
            .record_entered_at(instruction.target_index)
            .ok_or_else(|| refused(self.record, pc))?;
        let slot = self
            .program
            .record_slot(record)
            .and_then(|slot| i32::try_from(slot * 8).ok())
            .ok_or_else(|| refused(self.record, pc))?;

        self.enter(builder, windows, kinds, instruction);

        // Every argument is read before any is written, exactly as the switch
        // loop snapshots them: `Call2 x1, x0` still moves both values rather
        // than the one that survived the first write.
        let mut values = Vec::new();
        for index in 0..arity {
            values.push(get(builder, windows, instruction.regs[index]));
        }
        for (index, value) in values.into_iter().enumerate() {
            set(builder, windows, index as u8, value);
        }

        let base = builder
            .ins()
            .iconst(types::I64, self.shims.table as u64 as i64);
        let target =
            builder.ins().load(types::I64, table_flags(), base, slot);
        called.push(record);
        self.resume(builder, windows, kinds, target, instruction);
        Ok(false)
    }

    /// Charges one entered call against the counted depth ceiling.
    ///
    /// `machine::control::enter_call` tests the ceiling before it moves a
    /// single argument, so a refused call leaves the register file alone.
    fn enter(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        kinds: Block,
        instruction: &Instruction,
    ) {
        let depth = field(builder, windows.registers, CALL_DEPTH_OFFSET);
        let limit = field(builder, windows.registers, CALL_LIMIT_OFFSET);
        let admitted =
            builder.ins().icmp(IntCC::UnsignedLessThan, depth, limit);
        admit(
            builder,
            kinds,
            admitted,
            ErrorKind::CallDepthExceeded,
            instruction.pc,
        );
        let entered = builder.ins().iadd_imm(depth, 1);
        builder.ins().store(
            context_flags(),
            entered,
            windows.registers,
            CALL_DEPTH_OFFSET,
        );
    }

    /// Enters one already-resolved callee and resumes this call site.
    ///
    /// Both call spellings end the same way, because both leave a callee that
    /// may return here, may end the entered call, or may resume something
    /// else entirely -- and only the first of those is this lane's call.
    fn resume(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        kinds: Block,
        target: Value,
        instruction: &Instruction,
    ) {
        let pc = instruction.pc;
        let link = builder.ins().iconst(types::I64, i64::from(instruction.next));
        builder.ins().store(
            context_flags(),
            link,
            windows.registers,
            LR_OFFSET,
        );

        let reference = builder.import_signature(entry_signature(
            builder.func.signature.call_conv,
        ));
        // The callee reaches the same register file this body was handed, so
        // the variables are written out before it runs and read back after:
        // it may have written any register in it, including the ones this
        // body holds. Every status the call can end with is dispatched below
        // this point, so one reload serves all of them.
        spill(builder, windows);
        let call = builder
            .ins()
            .call_indirect(reference, target, &[windows.registers]);
        let status = builder.inst_results(call)[0];
        reload(builder, windows);

        let returned = builder.create_block();
        let propagating = builder.create_block();
        let unstructured = builder.create_block();
        let resumed = builder.create_block();
        let resuming =
            builder.ins().icmp_imm(IntCC::Equal, status, STATUS_RETURN);
        builder.ins().brif(resuming, returned, &[], propagating, &[]);

        builder.switch_to_block(propagating);
        builder.seal_block(propagating);
        // A callee that ended the entered call ended one this lane did not
        // open. The switch loop would have carried its own link register
        // onward; answering here with the callee's result instead would be a
        // different program, so it is refused.
        let ended = builder.ins().icmp_imm(IntCC::Equal, status, STATUS_OK);
        let forwarding = builder.create_block();
        builder.ins().brif(ended, unstructured, &[], forwarding, &[]);
        builder.switch_to_block(forwarding);
        builder.seal_block(forwarding);
        builder.ins().return_(&[status]);

        builder.switch_to_block(returned);
        builder.seal_block(returned);
        // The callee resumed whatever its link register named. This lane
        // resumes only its own call site, so a link register naming anything
        // else is refused rather than resumed here.
        let resumption = field(builder, windows.registers, LR_OFFSET);
        let ours = builder.ins().icmp_imm(
            IntCC::Equal,
            resumption,
            i64::from(instruction.next),
        );
        builder.ins().brif(ours, resumed, &[], unstructured, &[]);

        builder.switch_to_block(unstructured);
        builder.seal_block(unstructured);
        refuse(builder, kinds, ErrorKind::LaneUnavailable, pc);

        builder.switch_to_block(resumed);
    }

    /// Pushes one machine word onto the guest stack.
    fn push(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        fault: Block,
        kinds: Block,
        value: Value,
        pc: u32,
    ) -> Result<()> {
        let sp = get(builder, windows, STACK_POINTER);
        let lowered = builder.ins().iadd_imm(sp, -POINTER_BYTES);
        // `checked_sub` refuses the wrap before the window test would admit
        // the wrapped address as an ordinary one.
        let ordered =
            builder
                .ins()
                .icmp(IntCC::UnsignedLessThanOrEqual, lowered, sp);
        admit(builder, kinds, ordered, ErrorKind::MemoryOutOfBounds, pc);
        set_stack_pointer(builder, windows, kinds, lowered, pc);
        let address = self.resolve(
            builder,
            windows,
            fault,
            lowered,
            POINTER_BYTES as u64,
            true,
            kinds,
            pc,
        )?;
        builder.ins().store(guest_flags(), value, address, 0);
        Ok(())
    }

    /// Pops one machine word off the guest stack.
    fn pop(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        fault: Block,
        kinds: Block,
        pc: u32,
    ) -> Result<Value> {
        let sp = get(builder, windows, STACK_POINTER);
        let address = self.resolve(
            builder,
            windows,
            fault,
            sp,
            POINTER_BYTES as u64,
            false,
            kinds,
            pc,
        )?;
        let value = builder.ins().load(types::I64, guest_flags(), address, 0);
        let raised = builder.ins().iadd_imm(sp, POINTER_BYTES);
        set_stack_pointer(builder, windows, kinds, raised, pc);
        Ok(value)
    }

    /// Restores the frame pointer, the link register and the stack pointer.
    fn pop_frame(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        fault: Block,
        kinds: Block,
        pc: u32,
    ) -> Result<()> {
        let frame = field(builder, windows.registers, FP_OFFSET);
        set_stack_pointer(builder, windows, kinds, frame, pc);
        let restored = self.pop(builder, windows, fault, kinds, pc)?;
        builder.ins().store(
            context_flags(),
            restored,
            windows.registers,
            FP_OFFSET,
        );
        let link = self.pop(builder, windows, fault, kinds, pc)?;
        // `machine::stack::pop_frame` narrows the popped word to a program
        // counter and refuses the module when it does not fit.
        let narrow = builder.ins().icmp_imm(
            IntCC::UnsignedLessThanOrEqual,
            link,
            LINK_REGISTER_SENTINEL,
        );
        admit(builder, kinds, narrow, ErrorKind::InvalidModule, pc);
        builder.ins().store(
            context_flags(),
            link,
            windows.registers,
            LR_OFFSET,
        );
        Ok(())
    }

    /// Opens one frame and spills the callee-saved registers named by `aux`.
    ///
    /// The spill offsets are decided entirely by two immediate fields, so the
    /// walk over them happens here and the emitted body carries the resulting
    /// addresses alone. A mask naming more registers than the frame reserves
    /// room for is the module error the switch loop raises, at the same
    /// program counter, rather than a compilation refusal: the switch loop
    /// reaches this instruction and fails on it.
    fn push_frame_save(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        fault: Block,
        kinds: Block,
        instruction: &Instruction,
    ) -> Result<bool> {
        let pc = instruction.pc;
        let amount = instruction.immediate as u64;
        let full = match amount.checked_add(2 * POINTER_BYTES as u64) {
            Some(full) => full,
            None => {
                refuse(builder, kinds, ErrorKind::NumericOverflow, pc);
                return Ok(true);
            }
        };
        let old = get(builder, windows, STACK_POINTER);
        let new = builder.ins().iadd_imm(old, -(full as i64));
        let ordered =
            builder.ins().icmp(IntCC::UnsignedLessThanOrEqual, new, old);
        admit(builder, kinds, ordered, ErrorKind::MemoryOutOfBounds, pc);
        set_stack_pointer(builder, windows, kinds, new, pc);

        for (displacement, offset) in [
            (LR_OFFSET, -POINTER_BYTES),
            (FP_OFFSET, -2 * POINTER_BYTES),
        ] {
            let value = field(builder, windows.registers, displacement);
            let slot = builder.ins().iadd_imm(old, offset);
            let address = self.resolve(
                builder,
                windows,
                fault,
                slot,
                POINTER_BYTES as u64,
                true,
                kinds,
                pc,
            )?;
            builder.ins().store(guest_flags(), value, address, 0);
        }

        let framed = builder.ins().iadd_imm(new, amount as i64);
        builder.ins().store(
            context_flags(),
            framed,
            windows.registers,
            FP_OFFSET,
        );

        let mut offset = amount;
        for bit in 0..16 {
            if instruction.aux & (1 << bit) == 0 {
                continue;
            }
            let Some(next) = offset.checked_sub(POINTER_BYTES as u64) else {
                refuse(builder, kinds, ErrorKind::InvalidModule, pc);
                return Ok(true);
            };
            offset = next;
            let slot = builder.ins().iadd_imm(new, offset as i64);
            let address = self.resolve(
                builder,
                windows,
                fault,
                slot,
                POINTER_BYTES as u64,
                true,
                kinds,
                pc,
            )?;
            let value = get(builder, windows, 16 + bit as u8);
            builder.ins().store(guest_flags(), value, address, 0);
        }
        Ok(false)
    }

    /// Reloads the registers `aux` names and then closes the frame.
    fn pop_frame_restore(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        fault: Block,
        kinds: Block,
        instruction: &Instruction,
    ) -> Result<bool> {
        let pc = instruction.pc;
        let mut offset = instruction.immediate as u64;
        for bit in 0..16 {
            if instruction.aux & (1 << bit) == 0 {
                continue;
            }
            let Some(next) = offset.checked_sub(POINTER_BYTES as u64) else {
                refuse(builder, kinds, ErrorKind::InvalidModule, pc);
                return Ok(true);
            };
            offset = next;
            let sp = get(builder, windows, STACK_POINTER);
            let slot = builder.ins().iadd_imm(sp, offset as i64);
            let address = self.resolve(
                builder,
                windows,
                fault,
                slot,
                POINTER_BYTES as u64,
                false,
                kinds,
                pc,
            )?;
            let value =
                builder.ins().load(types::I64, guest_flags(), address, 0);
            set(builder, windows, 16 + bit as u8, value);
        }
        self.pop_frame(builder, windows, fault, kinds, pc)?;
        Ok(false)
    }

    /// Lowers one host operation into a direct call to the shim.
    fn host_call(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        host: Block,
        instruction: &Instruction,
    ) -> Result<bool> {
        let id = u8::try_from(instruction.aux)
            .ok()
            .and_then(::polyasm_format::syscall::Id::from_byte)
            .ok_or_else(|| refused(self.record, instruction.pc))?;
        let descriptor = ::polyasm_format::syscall::by_id(id as u8)
            .filter(|descriptor| {
                descriptor.params().len() <= 8
                    && descriptor.returns().len() <= 1
            })
            .ok_or_else(|| refused(self.record, instruction.pc))?;

        // The argument table is written from the integer bank at the widths
        // the descriptor names, which is `canonical_argument` performed once
        // here instead of on every call.
        for (index, param) in descriptor.params().iter().enumerate() {
            let bits = match param.ty() {
                ScalarType::I8 => 8,
                ScalarType::I16 => 16,
                ScalarType::I32 => 32,
                ScalarType::I64 => 64,
                _ => return Err(refused(self.record, instruction.pc)),
            };
            let value = get(builder, windows, index as u8);
            let value = if bits == 64 {
                value
            } else {
                builder.ins().band_imm(value, mask_for(bits))
            };
            builder.ins().store(
                context_flags(),
                value,
                windows.registers,
                HOSTCALL_ARGS_OFFSET + (index as i32) * 8,
            );
        }

        let reference = builder.import_signature(host_signature(
            builder.func.signature.call_conv,
        ));
        let target =
            builder.ins().iconst(types::I64, self.shims.host as i64);
        let arguments = [
            windows.registers,
            builder.ins().iconst(types::I32, i64::from(id as u8)),
            builder
                .ins()
                .iconst(types::I32, descriptor.params().len() as i64),
            builder.ins().iconst(types::I32, i64::from(self.record)),
            builder.ins().iconst(types::I32, i64::from(instruction.pc)),
        ];
        let call = builder
            .ins()
            .call_indirect(reference, target, &arguments);
        let status = builder.inst_results(call)[0];

        let served = builder.create_block();
        builder.ins().brif(status, host, &[], served, &[]);
        builder.switch_to_block(served);

        // A returned value lands in `x0` at the width the descriptor names,
        // through the same merge the switch loop performs.
        if let Some(result) = descriptor.returns().first() {
            let value = builder.ins().load(
                types::I64,
                context_flags(),
                windows.registers,
                HOSTCALL_RESULT_OFFSET,
            );
            match result.ty() {
                ScalarType::I8 | ScalarType::I16 | ScalarType::I32 => {
                    let bits = match result.ty() {
                        ScalarType::I8 => 8,
                        ScalarType::I16 => 16,
                        _ => 32,
                    };
                    let masked =
                        builder.ins().band_imm(value, mask_for(bits));
                    let narrow = truncate32(builder, masked);
                    set32(builder, windows, 0, narrow);
                }
                ScalarType::I64 => set(builder, windows, 0, value),
                _ => return Err(refused(self.record, instruction.pc)),
            }
        }
        Ok(false)
    }

    /// Resolves one guest address into a host address, or branches to `fault`.
    ///
    /// `crate::portable::memory::offset_range` admits an access only when
    /// `address + width <= bound`, so the bound test is over the access's last
    /// byte and not its first: checking the start alone would admit a wide
    /// access straddling the end of a window. `machine::memory::add_signed`
    /// additionally computes the displaced address in `i128` and refuses a
    /// result outside `u64`, so both additions here are guarded rather than
    /// left to wrap.
    ///
    /// `region` tries the three spellings in order -- direct, biased by the
    /// linear base, then biased by the private-stack base -- and the select
    /// chain below preserves that order.
    fn address(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        fault: Block,
        register: u8,
        offset: i64,
        width: u64,
        writes: bool,
        kinds: Block,
        pc: u32,
    ) -> Result<Value> {
        let base = get(builder, windows, register);
        let guest = builder.ins().iadd_imm(base, offset);
        // The displacement is a constant, so which way it may carry is known
        // here and only that one direction needs testing.
        let carried = match offset.signum() {
            1 => builder.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, guest, base),
            -1 => builder.ins().icmp(IntCC::UnsignedLessThanOrEqual, guest, base),
            _ => builder.ins().iconst(types::I8, 1),
        };
        self.window(
            builder, windows, fault, guest, carried, width, writes, kinds, pc,
        )
    }

    /// Resolves an already-computed guest address through the same windows.
    ///
    /// The frame opcodes address the stack by a pointer they have just
    /// derived rather than by a register and a constant displacement, and
    /// `machine::stack` reaches guest memory through the same `region` that
    /// every load and store does, so they resolve through it here too.
    fn resolve(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        fault: Block,
        guest: Value,
        width: u64,
        writes: bool,
        kinds: Block,
        pc: u32,
    ) -> Result<Value> {
        let carried = builder.ins().iconst(types::I8, 1);
        self.window(
            builder, windows, fault, guest, carried, width, writes, kinds, pc,
        )
    }

    /// Admits one resolved guest address into whichever window holds it.
    fn window(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        fault: Block,
        guest: Value,
        carried: Value,
        width: u64,
        writes: bool,
        kinds: Block,
        pc: u32,
    ) -> Result<Value> {
        let last = builder.ins().iadd_imm(guest, width as i64);
        let bounded =
            builder.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, last, guest);

        let linear_bias = builder
            .ins()
            .iconst(types::I64, ::polyasm::LINEAR_MEMORY_BASE as i64);
        let stack_bias = builder
            .ins()
            .iconst(types::I64, PORTABLE_STACK_BASE as i64);
        let from_linear = builder.ins().isub(guest, linear_bias);
        let from_stack = builder.ins().isub(guest, stack_bias);
        let linear_last = builder.ins().iadd_imm(from_linear, width as i64);
        let stack_last = builder.ins().iadd_imm(from_stack, width as i64);

        // Each window admits the access only when its last byte is inside,
        // and a biased spelling is only meaningful when the bias did not
        // itself carry below zero.
        let direct = builder.ins().icmp(
            IntCC::UnsignedLessThanOrEqual,
            last,
            windows.linear_len,
        );
        let biased_ordered =
            builder.ins().icmp(IntCC::UnsignedLessThanOrEqual, from_linear, guest);
        let biased_fits = builder.ins().icmp(
            IntCC::UnsignedLessThanOrEqual,
            linear_last,
            windows.linear_len,
        );
        let biased = builder.ins().band(biased_ordered, biased_fits);
        let stacked_ordered =
            builder.ins().icmp(IntCC::UnsignedLessThanOrEqual, from_stack, guest);
        let stacked_fits = builder.ins().icmp(
            IntCC::UnsignedLessThanOrEqual,
            stack_last,
            windows.stack_len,
        );
        let stacked = builder.ins().band(stacked_ordered, stacked_fits);

        let linear_offset = builder.ins().select(direct, guest, from_linear);
        let linear = builder.ins().iadd(windows.linear_base, linear_offset);
        let stack = builder.ins().iadd(windows.stack_base, from_stack);
        let in_linear = builder.ins().bor(direct, biased);
        let address = builder.ins().select(in_linear, linear, stack);

        let in_window = builder.ins().bor(in_linear, stacked);
        let guarded = builder.ins().band(carried, bounded);
        let admitted = builder.ins().band(guarded, in_window);
        // The program counter is recorded on the refusing edge alone. Storing
        // it before the branch put it on the path every admitted access takes,
        // and `alias_analysis` does not remove a store, so every access paid
        // for a value only a refusal ever reads.
        let resolved = builder.create_block();
        let refusing = builder.create_block();
        builder.ins().brif(admitted, resolved, &[], refusing, &[]);
        builder.switch_to_block(refusing);
        builder.seal_block(refusing);
        fault_pc(builder, windows, pc);
        builder.ins().jump(fault, &[]);
        builder.switch_to_block(resolved);

        // Both of the tests below belong on the admitted path alone, because
        // `Memory::write` reaches them only after `region` has answered: an
        // access that left every window is out of bounds on the other lane
        // whatever it would otherwise have been.
        if writes {
            // A store that landed on the private stack lowers the mark the
            // next `reset_stack` zeroes from. Only a store does, because the
            // switch loop lowers it in `Memory::write` and never in a read.
            // No test catches a lane that lowered it on a load as well:
            // over-zeroing is invisible to a guest and shows up only as a
            // memset the other lane never performed, so that restriction is
            // held by reading the switch loop rather than by a differential
            // case.
            let floor = field(builder, windows.registers, STACK_FLOOR_OFFSET);
            let reached = builder.ins().select(stacked, from_stack, floor);
            let lowered = builder.ins().umin(floor, reached);
            builder.ins().store(
                context_flags(),
                lowered,
                windows.registers,
                STACK_FLOOR_OFFSET,
            );
            self.writable(
                builder,
                windows,
                kinds,
                linear_offset,
                in_linear,
                width,
                pc,
            );
        }
        Ok(address)
    }

    /// Refuses a store that lands on the guest's non-writable data.
    ///
    /// A guest with no such data emits nothing here at all: the hull is
    /// known before a single instruction is lowered, and WebAssembly has no
    /// counterpart to this rule -- every linear byte is writable there -- so
    /// a guest that does not use it must not carry its cost.
    ///
    /// Where a hull exists the inline part is one overlap test against it,
    /// and only a store falling inside reaches the exact range table. That
    /// two-comparison cost is a difference in what the two languages mean by
    /// a store, not an engine option, and it stays.
    fn writable(
        &self,
        builder: &mut FunctionBuilder<'_>,
        windows: &Windows,
        kinds: Block,
        offset: Value,
        in_linear: Value,
        width: u64,
        pc: u32,
    ) {
        let Some(hull) = self.shims.hull.clone() else {
            return;
        };
        let below = builder.ins().icmp_imm(
            IntCC::UnsignedLessThan,
            offset,
            hull.end as i64,
        );
        let last = builder.ins().iadd_imm(offset, width as i64);
        let above = builder.ins().icmp_imm(
            IntCC::UnsignedGreaterThan,
            last,
            hull.start as i64,
        );
        let overlapping = builder.ins().band(below, above);
        // The offset is only an offset into linear memory where the access
        // resolved there. No admitted address can reach this test from the
        // private stack -- the two virtual bases are far enough apart that a
        // stack address biased by the linear one lands nowhere near a hull --
        // so removing this `band` breaks no test. It stays because the
        // property then rests on that numeric gap rather than on what the
        // instruction resolved to, and `memory.rs` states the gap as a
        // construction invariant rather than as a guarantee for this test.
        let candidate = builder.ins().band(overlapping, in_linear);

        let checking = builder.create_block();
        let admitted = builder.create_block();
        builder.ins().brif(candidate, checking, &[], admitted, &[]);

        builder.switch_to_block(checking);
        builder.seal_block(checking);
        let reference = builder.import_signature(readonly_signature(
            builder.func.signature.call_conv,
        ));
        let target = builder
            .ins()
            .iconst(types::I64, self.shims.readonly as u64 as i64);
        let len = builder.ins().iconst(types::I64, width as i64);
        let call = builder.ins().call_indirect(
            reference,
            target,
            &[windows.registers, offset, len],
        );
        let refuses = builder.inst_results(call)[0];
        let denied = builder.create_block();
        builder.ins().brif(refuses, denied, &[], admitted, &[]);

        builder.switch_to_block(denied);
        builder.seal_block(denied);
        refuse(builder, kinds, ErrorKind::MemoryReadOnly, pc);

        builder.switch_to_block(admitted);
    }
}

/// The blocks one lowered instruction leaves its own control flow for.
#[derive(Copy, Clone)]
struct Exits {
    /// Where an access that left every window reports itself.
    fault: Block,
    /// Where a host operation's own refusal is reported.
    host: Block,
    /// Where a refusal naming its own kind and program counter is reported.
    kinds: Block,
}

/// Continues only where `admitted` holds, refusing with `kind` otherwise.
fn admit(
    builder: &mut FunctionBuilder<'_>,
    kinds: Block,
    admitted: Value,
    kind: ErrorKind,
    pc: u32,
) {
    let admitting = builder.create_block();
    let refusal = refusal_arguments(builder, kind, pc);
    builder.ins().brif(admitted, admitting, &[], kinds, &refusal);
    builder.switch_to_block(admitting);
    builder.seal_block(admitting);
}

/// Refuses unconditionally with `kind`, ending the block it is emitted into.
fn refuse(
    builder: &mut FunctionBuilder<'_>,
    kinds: Block,
    kind: ErrorKind,
    pc: u32,
) {
    let refusal = refusal_arguments(builder, kind, pc);
    builder.ins().jump(kinds, &refusal);
}

/// Materializes the program counter and kind one refusal carries.
fn refusal_arguments(
    builder: &mut FunctionBuilder<'_>,
    kind: ErrorKind,
    pc: u32,
) -> [BlockArg; 2] {
    let pc = builder.ins().iconst(types::I64, i64::from(pc));
    let kind = builder.ins().iconst(types::I64, i64::from(kind as u8));
    [BlockArg::Value(pc), BlockArg::Value(kind)]
}

/// Writes the guest stack pointer through the test `set_sp` performs.
///
/// The window is the private stack alone, ends included: the pointer starts
/// at the exclusive top and a frame that walks back to it is in range even
/// though no access at it is.
fn set_stack_pointer(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows,
    kinds: Block,
    value: Value,
    pc: u32,
) {
    let above = builder.ins().icmp_imm(
        IntCC::UnsignedGreaterThanOrEqual,
        value,
        STACK_FLOOR,
    );
    let below = builder.ins().icmp_imm(
        IntCC::UnsignedLessThanOrEqual,
        value,
        STACK_CEILING,
    );
    let inside = builder.ins().band(above, below);
    admit(builder, kinds, inside, ErrorKind::MemoryOutOfBounds, pc);
    set(builder, windows, STACK_POINTER, value);
}

/// Returns the signature the atomic shim is entered through.
fn atomic_signature(
    call_conv: ::cranelift_codegen::isa::CallConv,
) -> Signature {
    let mut signature = Signature::new(call_conv);
    signature.params.push(AbiParam::new(types::I64));
    signature.params.push(AbiParam::new(types::I32));
    signature.params.push(AbiParam::new(types::I64));
    signature.params.push(AbiParam::new(types::I32));
    signature.params.push(AbiParam::new(types::I32));
    signature.returns.push(AbiParam::new(types::I32));
    signature
}

/// Returns the signature the indirect-call resolver is entered through.
fn indirect_signature(
    call_conv: ::cranelift_codegen::isa::CallConv,
) -> Signature {
    let mut signature = Signature::new(call_conv);
    signature.params.push(AbiParam::new(types::I64));
    signature.params.push(AbiParam::new(types::I64));
    signature.params.push(AbiParam::new(types::I64));
    signature.returns.push(AbiParam::new(types::I64));
    signature
}

/// Resolves one linked program counter to the entry-table slot that holds it.
///
/// The index is one `u64` per record, `(pc << 32) | slot`, sorted. Packing
/// the two into one word is what lets the search compare whole entries and
/// keeps the index one contiguous allocation. A counter naming no record's
/// entry answers `u64::MAX`, which the caller refuses rather than indexes
/// with.
///
/// # Safety
///
/// `index` must address `count` `u64`s that outlive the call.
unsafe extern "C" fn indirect_shim(index: u64, count: u64, pc: u64) -> u64 {
    let (Ok(count), Ok(index)) = (usize::try_from(count), usize::try_from(index))
    else {
        return u64::MAX;
    };
    // SAFETY: the caller pledges `count` live `u64`s at `index`.
    let entries =
        unsafe { ::core::slice::from_raw_parts(index as *const u64, count) };
    let wanted = pc << 32;
    match entries.binary_search(&wanted) {
        // An exact hit is impossible: the low half carries the slot, which
        // is never the zero this key names unless the first record is meant.
        Ok(found) => entries[found] & 0xffff_ffff,
        Err(found) => match entries.get(found) {
            Some(entry) if entry >> 32 == pc => entry & 0xffff_ffff,
            _ => u64::MAX,
        },
    }
}

/// Returns the signature every compiled record is entered through.
fn entry_signature(call_conv: ::cranelift_codegen::isa::CallConv) -> Signature {
    let mut signature = Signature::new(call_conv);
    signature.params.push(AbiParam::new(types::I64));
    signature.returns.push(AbiParam::new(types::I32));
    signature
}

/// Returns whether one opcode names another record rather than a position.
const fn calls(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
    )
}

/// Returns the signature the read-only shim is called through.
fn readonly_signature(
    call_conv: ::cranelift_codegen::isa::CallConv,
) -> Signature {
    let mut signature = Signature::new(call_conv);
    for _ in 0..3 {
        signature.params.push(AbiParam::new(types::I64));
    }
    signature.returns.push(AbiParam::new(types::I32));
    signature
}

/// Returns the signature every host shim is called through.
fn host_signature(call_conv: ::cranelift_codegen::isa::CallConv) -> Signature {
    let mut signature = Signature::new(call_conv);
    signature.params.push(AbiParam::new(types::I64));
    for _ in 0..4 {
        signature.params.push(AbiParam::new(types::I32));
    }
    signature.returns.push(AbiParam::new(types::I32));
    signature
}

/// Access widths of one addressing suite, indexed by its local opcode.
///
/// Six loads, then four stores, exactly as `machine::memory` orders them.
const ACCESS_BYTES: [u64; 10] = [1, 1, 2, 2, 4, 8, 1, 2, 4, 8];

/// Reports the local opcode and addressing mode of one displaced access.
///
/// The `o32` suite occupies `128..138` and the `z` suite `138..148`; the two
/// carry the same operands and differ only in the null base the second one
/// refuses. The guarded suites above them resolve a packed word instead and
/// are left to their own lowering.
fn displacing(opcode: Opcode) -> Option<(u32, bool)> {
    match crate::portable::decode::primary_index(opcode) {
        Some(primary @ 128..148) => Some(((primary - 128) % 10, primary >= 138)),
        _ => None,
    }
}

/// Returns whether one opcode ends a basic block.
///
/// The transferring ordinals are contiguous in the primary family -- the two
/// indirect forms, the two truth branches, the twelve register comparisons,
/// the forty immediate comparisons and the jump table -- so they are named by
/// range rather than one by one. A branch left out of this partition would
/// have its destination emitted into the middle of another block.
fn transfers(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Ret | Opcode::Jump | Opcode::Trap)
        || matches!(
            crate::portable::decode::primary_index(opcode),
            Some(9..=64)
        )
}

/// Returns whether one opcode is a comparing branch this lane lowers.
fn comparing_branch(opcode: Opcode) -> bool {
    matches!(crate::portable::decode::primary_index(opcode), Some(12..=63))
}

/// Builds the predicate one comparing branch tests.
///
/// The ordinal decides everything: `12..24` compare two registers, and
/// `24..64` compare one register against the instruction's own immediate,
/// which the even spellings carry as a byte and the odd ones as a word. How
/// that immediate reaches the comparison's width is the part a lane cannot
/// guess -- `machine::control::branch_immediate` sign-extends it for a signed
/// comparison and zero-extends it for an unsigned one, at each of the two
/// widths -- so all four extensions are spelled out here.
fn compare(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows,
    instruction: &Instruction,
) -> Option<Value> {
    /// The comparisons `compare_signed` answers, in its own order.
    const SIGNED: [IntCC; 6] = [
        IntCC::Equal,
        IntCC::NotEqual,
        IntCC::SignedLessThan,
        IntCC::SignedGreaterThan,
        IntCC::SignedLessThanOrEqual,
        IntCC::SignedGreaterThanOrEqual,
    ];
    /// The comparisons `compare_unsigned` answers, in its own order.
    const UNSIGNED: [IntCC; 4] = [
        IntCC::UnsignedLessThan,
        IntCC::UnsignedLessThanOrEqual,
        IntCC::UnsignedGreaterThan,
        IntCC::UnsignedGreaterThanOrEqual,
    ];
    /// The comparisons `branch_register` answers, in its own order.
    const PAIRED: [IntCC; 6] = [
        IntCC::Equal,
        IntCC::NotEqual,
        IntCC::SignedLessThan,
        IntCC::SignedLessThanOrEqual,
        IntCC::UnsignedLessThan,
        IntCC::UnsignedLessThanOrEqual,
    ];

    let index = crate::portable::decode::primary_index(instruction.opcode)?;
    let regs = instruction.regs;
    if index < 24 {
        let ordinal = (index - 12) as usize;
        let condition = *PAIRED.get(ordinal % 6)?;
        let (lhs, rhs) = if ordinal < 6 {
            (
                get32(builder, windows, regs[0]),
                get32(builder, windows, regs[1]),
            )
        } else {
            (
                get(builder, windows, regs[0]),
                get(builder, windows, regs[1]),
            )
        };
        return Some(builder.ins().icmp(condition, lhs, rhs));
    }

    let pair = (index - 24) / 2;
    // The even spelling of each pair carries a byte, the odd one a word.
    let narrow = index.is_multiple_of(2);
    let bits = instruction.aux;
    let byte = bits as u8;
    let (wide, condition, immediate) = if pair < 6 {
        let value = if narrow {
            i64::from(byte as i8) as u32
        } else {
            bits
        };
        (false, *SIGNED.get(pair as usize)?, i64::from(value))
    } else if pair < 10 {
        let value = if narrow { u32::from(byte) } else { bits };
        (false, *UNSIGNED.get((pair - 6) as usize)?, i64::from(value))
    } else if pair < 16 {
        let value = if narrow {
            i64::from(byte as i8)
        } else {
            i64::from(bits as i32)
        };
        (true, *SIGNED.get((pair - 10) as usize)?, value)
    } else {
        let value = if narrow {
            i64::from(byte)
        } else {
            i64::from(bits)
        };
        (true, *UNSIGNED.get((pair - 16) as usize)?, value)
    };
    let (ty, lhs) = if wide {
        (types::I64, get(builder, windows, regs[0]))
    } else {
        (types::I32, get32(builder, windows, regs[0]))
    };
    let rhs = builder.ins().iconst(ty, immediate);
    Some(builder.ins().icmp(condition, lhs, rhs))
}

/// Returns the low-`bits` mask one zero extension keeps.
const fn mask_for(bits: i64) -> i64 {
    if bits >= 64 {
        -1
    } else {
        (1_i64 << bits) - 1
    }
}

/// Charges one instruction against the budget, refusing when it is spent.
///
/// `machine::control::run` tests the budget before each instruction and
/// reports the instruction it could not retire, so the test precedes the
/// charge here too and the reported program counter is that same one.
fn spend_fuel(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows,
    exhausted: Block,
    pc: u32,
) {
    let fuel = builder.ins().load(
        types::I64,
        context_flags(),
        windows.registers,
        FUEL_OFFSET,
    );
    let spent = builder.ins().icmp_imm(IntCC::Equal, fuel, 0);
    let charged = builder.create_block();
    let spending = builder.create_block();
    builder.ins().brif(spent, spending, &[], charged, &[]);
    builder.switch_to_block(spending);
    builder.seal_block(spending);
    fault_pc(builder, windows, pc);
    builder.ins().jump(exhausted, &[]);
    builder.switch_to_block(charged);
    let remaining = builder.ins().iadd_imm(fuel, -1);
    builder.ins().store(
        context_flags(),
        remaining,
        windows.registers,
        FUEL_OFFSET,
    );
}

/// Records the program counter a refusal is about to report.
fn fault_pc(builder: &mut FunctionBuilder<'_>, windows: &Windows, pc: u32) {
    let value = builder.ins().iconst(types::I64, i64::from(pc));
    builder.ins().store(
        context_flags(),
        value,
        windows.registers,
        FAULT_PC_OFFSET,
    );
}

/// Loads one 64-bit field out of the register-file record.
fn field(
    builder: &mut FunctionBuilder<'_>,
    registers: Value,
    offset: i32,
) -> Value {
    builder
        .ins()
        .load(types::I64, context_flags(), registers, offset)
}

/// Returns the SSA variable one integer register was promoted into.
fn promoted_variable(windows: &Windows, register: u8) -> Option<Variable> {
    windows.integer.get(usize::from(register)).copied().flatten()
}

/// Reads one guest integer register.
///
/// A promoted register is read out of its variable, which the frontend
/// resolves to a host register or to a block parameter carrying it in from
/// wherever it was last written. Only an unpromoted one is a load.
fn get(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows,
    register: u8,
) -> Value {
    match promoted_variable(windows, register) {
        Some(variable) => builder.use_var(variable),
        None => field(
            builder,
            windows.registers,
            INTEGER_OFFSET + i32::from(register) * 8,
        ),
    }
}

/// Writes one guest integer register.
fn set(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows,
    register: u8,
    value: Value,
) {
    if let Some(variable) = promoted_variable(windows, register) {
        builder.def_var(variable, value);
        return;
    }
    builder.ins().store(
        context_flags(),
        value,
        windows.registers,
        INTEGER_OFFSET + i32::from(register) * 8,
    );
}

/// Writes every promoted register back into the register file.
///
/// This is emitted only where something outside this body reads the file:
/// before a call, whose callee shares it, and at the two returns whose
/// caller reads it. `enter` drops the file unread after every other status,
/// so a refusal writes nothing back -- which is also what keeps a promoted
/// register from being held live across the refusing edge of every bounds
/// test in the body.
fn spill(builder: &mut FunctionBuilder<'_>, windows: &Windows) {
    for register in 0..windows.integer.len() {
        let Some(variable) = windows.integer[register] else {
            continue;
        };
        let value = builder.use_var(variable);
        builder.ins().store(
            context_flags(),
            value,
            windows.registers,
            INTEGER_OFFSET + register as i32 * 8,
        );
    }
}

/// Reads every promoted register back out of the register file.
///
/// A callee shares this file and may have written any register in it, so a
/// call site that kept its variables would carry values the callee replaced.
fn reload(builder: &mut FunctionBuilder<'_>, windows: &Windows) {
    for register in 0..windows.integer.len() {
        let Some(variable) = windows.integer[register] else {
            continue;
        };
        let value = field(
            builder,
            windows.registers,
            INTEGER_OFFSET + register as i32 * 8,
        );
        builder.def_var(variable, value);
    }
}

/// Reads one float slot at the type the access names.
///
/// `machine::state` keeps a single-precision value in a slot's low half, and
/// the host is little-endian, so a narrow read is the same address as a wide
/// one.
fn float_slot(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows,
    register: u8,
    ty: types::Type,
) -> Value {
    builder.ins().load(
        ty,
        context_flags(),
        windows.registers,
        FLOATING_OFFSET + i32::from(register) * 8,
    )
}

/// Writes one float slot at the width of the value it is given.
///
/// A narrow write reaches the low half alone, which is exactly what
/// `set_float_bits32` does: the half above it belongs to a double-precision
/// value and is left as it was found.
fn set_float_slot(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows,
    register: u8,
    value: Value,
) {
    builder.ins().store(
        context_flags(),
        value,
        windows.registers,
        FLOATING_OFFSET + i32::from(register) * 8,
    );
}

/// Loads one guest floating register out of the float bank.
fn get_float(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows,
    register: u8,
) -> Value {
    field(
        builder,
        windows.registers,
        FLOATING_OFFSET + i32::from(register) * 8,
    )
}

/// Stores one guest floating register back into the float bank.
fn set_float(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows,
    register: u8,
    value: Value,
) {
    builder.ins().store(
        context_flags(),
        value,
        windows.registers,
        FLOATING_OFFSET + i32::from(register) * 8,
    );
}

/// Loads one guest integer register narrowed to the 32 bits a word reads.
fn get32(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows,
    register: u8,
) -> Value {
    let value = get(builder, windows, register);
    truncate32(builder, value)
}

/// Writes one 32-bit result the way `machine::state::set32` does.
///
/// The switch loop keeps the destination's upper half: a word-sized opcode
/// names 32 bits and leaves the rest of the register alone. Zero-extending
/// instead would clear bits the interpreter preserves, so the same guest
/// would observe a different register file on the two lanes.
fn set32(
    builder: &mut FunctionBuilder<'_>,
    windows: &Windows,
    register: u8,
    value: Value,
) {
    let previous = get(builder, windows, register);
    let high = builder
        .ins()
        .band_imm(previous, 0xffff_ffff_0000_0000_u64 as i64);
    let wide = builder.ins().uextend(types::I64, value);
    let merged = builder.ins().bor(high, wide);
    set(builder, windows, register, merged);
}

/// Narrows one register value to the 32 bits a word-sized opcode reads.
fn truncate32(builder: &mut FunctionBuilder<'_>, value: Value) -> Value {
    builder.ins().ireduce(types::I32, value)
}
