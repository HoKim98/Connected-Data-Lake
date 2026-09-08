//! Reading back what is emitted.
//!
//! A test that wants to know whether an optimization happened has to ask the
//! bytes, not the clock. This walks a finished image the same way a loader
//! would and answers what shape each record came out in: whether it moved the
//! stack pointer, whether a repetition stayed a loop or is flattened, how
//! wide the loop it kept is, and whether a call is bound to a record or left
//! to a host trampoline.

use ::polyasm_format::{
    executable::{
        Function, Instruction, Linkage, Opcode, RelocationTarget,
        decode as decode_executable, instructions,
    },
    transfer::calls_direct,
    wire::{WireOperand, offset as wire_offset},
};
use ::polytime_core::{
    Result,
    portable::container::{ExecutableContainer, decode as container_of},
};
use ::wasm_direct_core::{error::bail, primitive::Primitive};

/// What one emitted record is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordShape {
    /// Direct calls bound to a record in this same image.
    pub bound_calls: u32,
    /// Immediates materialized into a register.
    pub constants: u32,
    /// Frame links pushed, which is one for a body that enters another.
    pub frame_pushes: u32,
    /// Calls left to the host trampoline.
    pub host_calls: u32,
    /// Host-owned ePipe commands entered through their dedicated instruction.
    pub epipe_run_host: u32,
    /// Reads of the current runtime work through their dedicated instruction.
    pub runtime_work_reads: u32,
    /// Runtime work aborts through their dedicated instruction.
    pub runtime_work_aborts: u32,
    /// Runtime work wakes through their dedicated instruction.
    pub runtime_work_wakes: u32,
    /// Wakes of the current runtime work through their dedicated instruction.
    pub runtime_work_wakes_current: u32,
    /// Framed instructions in this record.
    pub instructions: u32,
    /// Loads of any width.
    pub loads: u32,
    /// Instructions inside the widest loop, zero when there is no loop.
    pub loop_body: u32,
    /// Transfers whose displacement runs backward, which is a loop.
    pub loops: u32,
    /// Register-to-register moves.
    pub moves: u32,
    /// This record's name.
    pub name: String,
    /// Stack reservations, which is one for a body that laid out a frame.
    pub stack_allocations: u32,
    /// Bytes this record reserved on the stack.
    pub stack_bytes: u32,
    /// Stores of any width.
    pub stores: u32,
    /// Conditional and unconditional transfers taken forward.
    pub transfers: u32,
}

impl RecordShape {
    /// Answers whether this record reserved no stack of its own.
    ///
    /// It read `frame_pushes == 0 && stack_allocations == 0` and was called
    /// "left the stack pointer alone", which read two unlike things as one. A
    /// frame word is a debt to a caller — the set of bank registers this body
    /// destroys and owes a reading of — and a stack reservation is a working
    /// frame the body computes in. A body can owe the first without wanting
    /// the second, and reading them together made the two
    /// indistinguishable.
    ///
    /// So this asks the half about the working frame alone. A record
    /// answering true here computes in registers from entry to return: it
    /// borrowed no slot, spilled nothing and evicted nothing, whatever it
    /// owes the caller above it. Whether it owes anything is `frame_pushes`,
    /// which `Lowering::settle_promises` takes back down to nothing for a
    /// body that destroys no bank register at all.
    #[inline]
    pub const fn reserves_no_stack(&self) -> bool {
        self.stack_allocations == 0 && self.stack_bytes == 0
    }

    /// Answers whether this record repeats rather than repeating its text.
    #[inline]
    pub const fn is_rolled(&self) -> bool {
        self.loops != 0
    }
}

/// What one emitted image is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageShape {
    /// Data objects the image carries.
    pub data: usize,
    /// The record the image is entered through, absent where it names none.
    pub entry: Option<u32>,
    /// Host operations the image imports, one record each however many
    /// call sites name them.
    pub imports: Vec<String>,
    /// Every defined record, in image order.
    pub records: Vec<RecordShape>,
}

impl ImageShape {
    /// Answers one record by name.
    #[inline]
    pub fn record(&self, name: &str) -> Option<&RecordShape> {
        self.records.iter().find(|record| record.name == name)
    }

    /// Answers how many call sites in the whole image are still unbound.
    ///
    /// A bound call names a record this image defines and reaches it
    /// directly; anything else is a trampoline through the host.
    #[inline]
    pub fn trampolines(&self) -> u32 {
        self.records.iter().map(|record| record.host_calls).sum()
    }
}

/// Reads a finished PolyASM container back into its shape.
///
/// The envelope is opened through [`::polytime_core::portable::container`]
/// and never by taking the payload as a section table, which is the same
/// reader `Bodies::open` reaches for and for the same reason: a payload
/// carries domain records before its section table whenever the artifact came
/// from a source language, and only an artifact that has none begins with the
/// table. Reading the payload as a table directly answers every guest this
/// lane actually emits with "no section table", so what stood here could read
/// back the fixtures written beside it and nothing else.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "llvm_shape",
    level = tracing::Level::INFO,
    skip(image),
    err(Display),
))]
pub fn shape(image: &[u8]) -> Result<ImageShape> {
    let ExecutableContainer { header, sections } = match container_of(image) {
        Err(error) => bail!(InvalidData, "not a container: {error}"),
        Ok(decoded) => decoded,
    };
    let mut answer = ImageShape {
        entry: header.entry,
        ..ImageShape::default()
    };
    for section in &sections {
        let Ok(decoded) = decode_executable(section) else {
            continue;
        };
        answer.data = answer.data.saturating_add(decoded.data().len());
        for function in decoded.functions() {
            if function.linkage() == Linkage::Import {
                answer.imports.push(function.name().into());
                continue;
            }
            answer.records.push(record_shape(function)?);
        }
    }
    Ok(answer)
}

/// Reads one record back into the shape it came out as.
///
/// Walking the framed stream is the only way to answer what a selection did:
/// the bytes are the evidence and the lowering's own account of itself is not.
fn record_shape(function: &Function) -> Result<RecordShape> {
    let mut shape = RecordShape {
        name: function.name().into(),
        ..RecordShape::default()
    };
    let frames = match instructions(function.code(), function.code_size()) {
        Err(error) => bail!(InvalidData, "record does not frame: {error}"),
        Ok(frames) => frames,
    };
    let mut starts = Vec::new();
    let mut widest = 0_usize;
    let mut pc = 0_u32;
    for frame in frames {
        starts.push(pc);
        shape.instructions += 1;
        classify(&mut shape, frame);
        if let Some(displacement) = displacement(frame) {
            if displacement < 0 {
                shape.loops += 1;
                let target = pc.saturating_add_signed(displacement);
                let body = starts
                    .iter()
                    .filter(|start| **start >= target && **start <= pc)
                    .count();
                widest = widest.max(body);
            } else {
                shape.transfers += 1;
            }
        }
        pc = pc.saturating_add(u32::from(frame.advance()));
    }
    let Some(loop_body) = u32::try_from_usize(widest) else {
        bail!(InvalidData, "a loop body is longer than a record can be");
    };
    shape.loop_body = loop_body;
    for relocation in function.relocations() {
        match relocation.target {
            RelocationTarget::Function => shape.bound_calls += 1,
            RelocationTarget::Syscall => {}
            RelocationTarget::Data | RelocationTarget::FunctionOffset => {}
        }
    }
    Ok(shape)
}

/// Counts one instruction under whichever heading it belongs to.
///
/// The headings are the ones a test asks about (memory traffic, frames,
/// constants, calls), so a question about an optimization has a number.
fn classify(shape: &mut RecordShape, frame: Instruction<'_>) {
    match frame.opcode() {
        Opcode::PushFrame | Opcode::PushFrameSave => shape.frame_pushes += 1,
        Opcode::StackAlloc32 => {
            shape.stack_allocations += 1;
            if let Some(bytes) = frame.operands().get(..4) {
                shape.stack_bytes = shape.stack_bytes.saturating_add(
                    u32::from_le_bytes(match bytes.try_into() {
                        Err(_) => [0; 4],
                        Ok(bytes) => bytes,
                    }),
                );
            }
        }
        Opcode::CallIndirectHost => shape.host_calls += 1,
        Opcode::EpipeRunHost => shape.epipe_run_host += 1,
        Opcode::RuntimeWorkRead => shape.runtime_work_reads += 1,
        Opcode::RuntimeWorkAbort => shape.runtime_work_aborts += 1,
        Opcode::RuntimeWorkWake => shape.runtime_work_wakes += 1,
        Opcode::RuntimeWorkWakeCurrent => shape.runtime_work_wakes_current += 1,
        Opcode::Xmov => shape.moves += 1,
        Opcode::MemoryCopy8 => {
            shape.loads += 1;
            shape.stores += 1;
        }
        Opcode::Xconst8
        | Opcode::Xconst16
        | Opcode::Xconst32
        | Opcode::Xconst64
        | Opcode::Xzero
        | Opcode::Xone => shape.constants += 1,
        opcode if is_load(opcode) => shape.loads += 1,
        opcode if is_store(opcode) => shape.stores += 1,
        _ => {}
    }
}

/// Whether one opcode reads memory.
///
/// Named rather than matched inline because the memory-traffic count is the
/// measurement this lane exists to move, and it must mean one thing.
fn is_load(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::XLoad8U32O32
            | Opcode::XLoad8S32O32
            | Opcode::XLoad16LeU32O32
            | Opcode::XLoad16LeS32O32
            | Opcode::XLoad32LeO32
            | Opcode::XLoad64LeO32
            | Opcode::XLoad8U32O64
            | Opcode::XLoad8S32O64
            | Opcode::XLoad16LeU32O64
            | Opcode::XLoad16LeS32O64
            | Opcode::XLoad32LeO64
            | Opcode::XLoad64LeO64
            | Opcode::XLoad8U32Z
            | Opcode::XLoad8S32Z
            | Opcode::XLoad16LeU32Z
            | Opcode::XLoad16LeS32Z
            | Opcode::XLoad32LeZ
            | Opcode::XLoad64LeZ
    )
}

/// Whether one opcode writes memory.
///
/// The counterpart of [`is_load`], and kept beside it for the same reason.
fn is_store(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::XStore8O32
            | Opcode::XStore16LeO32
            | Opcode::XStore32LeO32
            | Opcode::XStore64LeO32
            | Opcode::XStore8O64
            | Opcode::XStore16LeO64
            | Opcode::XStore32LeO64
            | Opcode::XStore64LeO64
            | Opcode::XStore8Z
            | Opcode::XStore16LeZ
            | Opcode::XStore32LeZ
            | Opcode::XStore64LeZ
    )
}

/// Answers the control-transfer displacement one row carries, if it is one.
///
/// A backward displacement is how a loop is recognised without decoding
/// control flow, which is what lets a test ask whether a repetition stayed a
/// loop.
fn displacement(frame: Instruction<'_>) -> Option<i32> {
    let opcode = frame.opcode();
    let operand = match opcode {
        Opcode::Jump | Opcode::BrIf | Opcode::BrIfNot => WireOperand::Target,
        opcode if calls_direct(opcode) => WireOperand::Record,
        _ => return None,
    };
    let at = wire_offset(opcode.operand_layout(), operand)?;
    let bytes = frame.operands().get(at..at + 4)?;
    Some(i32::from_le_bytes(bytes.try_into().ok()?))
}
