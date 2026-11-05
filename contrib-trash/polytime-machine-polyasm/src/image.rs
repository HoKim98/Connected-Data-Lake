//! Byte output: what every opened record becomes together, a `.poly` file.
//!
//! A [`crate::machine::PolyasmMachine`] writes one record's instructions at a
//! time, because that is what a [`::polytime_core::machine::Machine`] is
//! asked for. This is the other half, and it is the half the design puts in
//! this crate and in no frontend: the container those instructions stand in.
//! Every frontend stops at PolyASM operations and registers, and what turns
//! them into a file is here.
//!
//! # Every instruction is re-read through the format before it is written
//!
//! The machine answers a [`crate::machine::Frame`] per instruction rather
//! than a framed byte string, because framing owns a `Vec` and a machine is
//! hardware as often as software. So the frames arrive here and each one is
//! rebuilt through [`InstructionRecord::new`], which stops at an operand string
//! the opcode's own schema has no room for. That check is load-bearing: it is
//! the check that has caught operand-layout mistakes in this tree twice, and
//! running it at the boundary where the bytes are produced means every `.poly`
//! this crate emits is checked against the instruction set, instruction by
//! instruction, before anything is asked to decode it.
//!
//! # Every ordinal gets a function, opened or unopened
//!
//! A call names a record by ordinal, a relocation resolves by index, and the
//! linker stops at a relocation naming an index with no defined body. So every
//! ordinal up to the highest anything named gets a function, and one that is
//! left unopened is a body of [`Opcode::Trap`]. That is the honest answer (the
//! record exists and this image holds no body to run for it), and it is what
//! makes a partially placed program a file the linker accepts.
//!
//! # Every host call the image reaches is imported
//!
//! A `CallIndirectHost` carries a syscall id and nothing else, and the loader
//! stops at a program naming a host call outside the image's imports. The
//! imports are therefore derived from the instructions rather than declared
//! beside them: the frames are scanned, each id is resolved through
//! `polyasm-format`'s own descriptor table, and the descriptor's name and ABI
//! are what the import carries. Nothing here spells a signature.
//!
//! Names ascend. The format stops at an image whose function names fall out
//! of that order, so
//! the records take the low indices under a fixed-width upper-case name and
//! the imports follow in name order, which is why [`record_name`] pads.
//!
//! # Every `.poly` a frontend answers is written here
//!
//! [`encode`] is the whole road from a machine a backend directed. A frontend
//! that lowered through [`crate::body`] has records with real names, a real
//! ABI and read-only data beside them, so it builds its own [`Image`] and
//! borrows only the envelope: [`envelope`] for an image alone, and
//! [`sealed`] for an image and the sections it carries beside its executable
//! one, a work lifecycle table among them. A frontend that also closes a
//! semantic graph, the compiler's interchange link, writes its
//! [`::polyasm::Module`] through [`module`]. Every road ends in the same
//! bytes written by the same encoders.

use ::alloc::string::String;
use ::alloc::vec::Vec;
use ::polyasm_format::{
    Header, Section,
    container::Container,
    encode_container,
    executable::{
        self, CallingConvention, DefinedFunction, Function, Image,
        InstructionRecord, InstructionStream, Linkage, Opcode, OperandSite,
        Relocation, RelocationKind, RelocationTarget, SyscallFunction,
    },
    syscall::{self, Descriptor},
};
use ::polytime_core::{Result, environment::Environment};
use ::wasm_direct_core::error::bail;

use crate::{
    consts::{
        ASCII_DIGIT_ZERO, DECIMAL_RADIX, NO_SOURCES, OPERAND_OFFSET,
        RECORD_NAME_BYTES, RECORD_NAME_DIGITS, RECORD_NAME_PREFIX,
        RECORD_NAME_PREFIX_BYTES,
    },
    emit::PolyasmMachine,
    options::PolyasmMachineOptions,
};

/// Writes one record's linker name and answers it.
///
/// Fixed width and zero padded, because the format stops at an image whose
/// function names fall out of strict ascent and only a fixed width makes
/// decimal order and lexicographic order the same order. The caller lends the
/// buffer so that naming a record allocates nothing, which is what lets the
/// name be read at the two places that must agree on it, the function that
/// defines a record and the relocation that calls one.
pub fn record_name(
    ordinal: u32,
    into: &mut [u8; RECORD_NAME_BYTES],
) -> Result<&str> {
    into[0] = RECORD_NAME_PREFIX;
    let mut value = ordinal;
    for index in (0..RECORD_NAME_DIGITS).rev() {
        let Some(slot) = into.get_mut(RECORD_NAME_PREFIX_BYTES + index) else {
            break;
        };
        *slot = ASCII_DIGIT_ZERO + lowest_decimal_digit(value);
        value /= DECIMAL_RADIX;
    }
    match ::core::str::from_utf8(into) {
        Err(_) => bail!(InvalidData, "a record name holds bytes outside UTF-8"),
        Ok(name) => Ok(name),
    }
}

/// Writes every opened record as one `.poly` container into a lent slice.
///
/// The slice, because this is what a caller with
/// a fixed output buffer needs and it is the shape every other machine in this
/// tree answers bytes in. The container is built once and copied, which costs
/// one pass and keeps `polyasm-format`'s own encoders (the only correct writers
/// of this format) as the things that produce it.
#[::wasm_direct_core::tracing::instrument(
    name = "polyasm_container",
    level = Level::INFO,
    err(Display),
)]
pub fn container<
    const REGISTERS: usize,
    const CODE: usize,
    const STEPS: usize,
>(
    machine: &PolyasmMachine<REGISTERS, CODE, STEPS>,
    into: &mut [u8],
) -> Result<usize> {
    let bytes = encode(machine)?;
    let Some(slot) = into.get_mut(..bytes.len()) else {
        bail!(
            OutOfMemory,
            "a container of {} bytes is written into {}",
            bytes.len(),
            into.len()
        )
    };
    slot.copy_from_slice(&bytes);
    Ok(bytes.len())
}

/// Answers the `.poly` container bytes every opened record spells.
///
/// Separate from [`container`] because the bytes are what a caller holding a
/// heap actually wants, and copying them into a slice only to copy them
/// out again would be the cost of a signature rather than of the work.
pub fn encode<const REGISTERS: usize, const CODE: usize, const STEPS: usize>(
    machine: &PolyasmMachine<REGISTERS, CODE, STEPS>,
) -> Result<Vec<u8>> {
    envelope(&image(machine)?, machine.options().memory_bytes)
}

/// Wraps one built executable image in the container a `.poly` file is.
///
/// Taken by reference to an [`Image`] rather than driven from a machine,
/// because a frontend that lowered through [`crate::body`] has records with
/// real names, a real ABI and read-only data beside them, and only it says
/// what those are. What it says once and borrows is the envelope, so this is
/// the half it borrows.
pub fn envelope(built: &Image, memory_bytes: u64) -> Result<Vec<u8>> {
    sealed(built, &[executable(built)?], memory_bytes)
}

/// Encodes the executable section one built image is.
///
/// Apart from [`sealed`] because a frontend that measures its memory against
/// the linked sections reads them before the container is written.
pub fn executable(built: &Image) -> Result<Section> {
    match executable::encode(built) {
        Err(error) => {
            bail!(InvalidData, "the emitted image fails its check: {error}")
        }
        Ok(section) => Ok(section),
    }
}

/// Wraps one built image's sections in the container a `.poly` file is.
///
/// The executable section [`executable`] answers for `built` stands first,
/// and every section the program carries beside it follows in the order
/// given.
///
/// The entry and the function count are read off the image rather than taken
/// as arguments. The linker stops at a header that disagrees with the section
/// it wraps, and the way to keep a disagreement out is to have nowhere to
/// write one.
pub fn sealed(
    built: &Image,
    sections: &[Section],
    memory_bytes: u64,
) -> Result<Vec<u8>> {
    let Ok(functions) = u32::try_from(built.functions().len()) else {
        bail!(
            OutOfMemory,
            "an image carries more records than a container"
        )
    };
    let header = Header {
        entry: built.entry(),
        function_count: functions,
        memory_bytes,
        source_count: NO_SOURCES,
    };
    let container = Container {
        domain: &[],
        header,
        sections,
    };
    match encode_container(container) {
        Err(error) => {
            bail!(InvalidData, "the container encoding stops: {error}")
        }
        Ok(bytes) => Ok(bytes),
    }
}

/// Writes one closed semantic module, its records, its sources and its
/// sections, as the container a `.poly` file is.
///
/// The module states its own header: its entry, one function record per
/// executable record, and its sources. `polyasm`'s encoder writes every
/// record, field for field, the same records every reader reads.
pub fn module(module: &::polyasm::Module) -> Result<Vec<u8>> {
    match ::polyasm::Encoder.encode_structural(module) {
        Err(error) => {
            bail!(InvalidData, "the container encoding stops: {error}")
        }
        Ok(bytes) => Ok(bytes),
    }
}

/// Answers the executable image every opened record spells.
///
/// Exposed rather than kept private because it is what a caller assembling a
/// container with sections of its own (a work lifecycle table, say) has to
/// have: the section this crate produces is one of several such a container
/// carries, and only the caller knows the rest.
pub fn image<const REGISTERS: usize, const CODE: usize, const STEPS: usize>(
    machine: &PolyasmMachine<REGISTERS, CODE, STEPS>,
) -> Result<Image> {
    let options = machine.options();
    let declared = declared(machine)?;
    if options.entry >= declared {
        bail!(
            InvalidInput,
            "record {} is entered and only {declared} are written",
            options.entry
        )
    }
    // The machine's own pointer width stands in the section header, so the
    // container carries the width it was spelled at whatever its imports
    // settle.
    let width = machine.capabilities().pointer_width;
    let mut built = Image::empty_at(Some(options.entry), width);
    for ordinal in 0..declared {
        built.push_function(record(machine, options, ordinal)?);
    }
    for descriptor in hosts(machine)? {
        built.push_function(Function::syscall(SyscallFunction {
            call_conv: CallingConvention::Fast,
            name: String::from(descriptor.name()),
            params: descriptor
                .params()
                .iter()
                .map(|slot| slot.at(width))
                .collect(),
            returns: descriptor
                .returns()
                .iter()
                .map(|slot| slot.at(width))
                .collect(),
            syscall_id: descriptor.id().to_byte(),
        }));
    }
    Ok(built)
}

/// Answers how many records the image has to define.
///
/// One past the highest ordinal anything named, which differs from how
/// many are opened: a call names a record this machine left unwritten at times,
/// and the image still has to carry a defined body at that index for the
/// relocation to resolve.
fn declared<const REGISTERS: usize, const CODE: usize, const STEPS: usize>(
    machine: &PolyasmMachine<REGISTERS, CODE, STEPS>,
) -> Result<u32> {
    let mut declared = 0_u32;
    let named = machine
        .opened()
        .iter()
        .map(|opened| opened.record)
        .chain(machine.relocations().iter().map(|called| called.record))
        .chain(
            machine
                .address_relocations()
                .iter()
                .filter(|relocation| {
                    relocation.target == RelocationTarget::Function
                })
                .map(|relocation| relocation.target_index),
        );
    for ordinal in named {
        let Some(past) = ordinal.checked_add(1) else {
            bail!(OutOfMemory, "a record is named at an ordinal with no next")
        };
        declared = declared.max(past);
    }
    if declared == 0 {
        bail!(InvalidInput, "an image needs a record to enter")
    }
    Ok(declared)
}

/// Answers one ordinal's function, written or stubbed.
fn record<const REGISTERS: usize, const CODE: usize, const STEPS: usize>(
    machine: &PolyasmMachine<REGISTERS, CODE, STEPS>,
    options: &PolyasmMachineOptions,
    ordinal: u32,
) -> Result<Function> {
    let mut spelling = [0_u8; RECORD_NAME_BYTES];
    let name = record_name(ordinal, &mut spelling)?;
    let Some(frames) = machine.record(ordinal) else {
        return Ok(Function::defined(DefinedFunction {
            alignment: options.record_align,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: String::from(name),
            params: Vec::new(),
            relocations: Vec::new(),
            returns: Vec::new(),
            stream: trap_stream()?,
        }));
    };
    let mut records = Vec::with_capacity(frames.len());
    for frame in frames {
        let operands = machine.operands(frame).to_vec();
        records.push(InstructionRecord {
            advance: frame.advance,
            opcode: frame.opcode,
            operand_offset: frame.operand_offset,
            operands,
        });
    }
    let stream = match InstructionStream::try_encoded(&records) {
        Err(error) => {
            bail!(InvalidData, "record {ordinal} framing stops: {error}")
        }
        Ok(stream) => stream,
    };
    let relocations = relocations(machine, ordinal, &stream)?;
    let mut function = Function::defined(DefinedFunction {
        alignment: options.record_align,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: String::from(name),
        params: Vec::new(),
        relocations,
        returns: Vec::new(),
        stream,
    });
    if let Some(marker) = machine.marker_for(ordinal) {
        function.request(marker.requested);
        if let Some(dot) = marker.approximate_dot {
            function = function.with_approximate_dot(dot);
        }
    }
    Ok(function)
}

/// Answers the body of a record nothing opened.
///
/// One `Trap` and nothing else. A body that stops beats one that falls
/// through to the next record's first instruction, and the format takes
/// nonempty bodies alone.
fn trap_stream() -> Result<InstructionStream> {
    let record = InstructionRecord {
        advance: OPERAND_OFFSET,
        opcode: Opcode::Trap,
        operand_offset: OPERAND_OFFSET,
        operands: Vec::new(),
    };
    match InstructionStream::try_encoded(&[record]) {
        Err(error) => bail!(InvalidData, "a lone trap framing stops: {error}"),
        Ok(stream) => Ok(stream),
    }
}

/// Answers every relocation one record's instructions leave to the linker.
///
/// Derived by walking the record's own frames rather than by collecting notes
/// as they are made, because the format demands that a function's
/// relocations ascend by offset and stay disjoint: a walk in instruction
/// order gives that ordering for free, where a note list would have to be
/// sorted and then checked.
///
/// A relocation is placed against the instruction it belongs to rather than
/// against the byte its operand occupies, because that is what a pc-relative
/// distance is resolved against, the decoder adds what the linker wrote to the
/// instruction's own program counter, so naming the operand would land every
/// call short by the width of a tag.
fn relocations<
    const REGISTERS: usize,
    const CODE: usize,
    const STEPS: usize,
>(
    machine: &PolyasmMachine<REGISTERS, CODE, STEPS>,
    ordinal: u32,
    stream: &InstructionStream,
) -> Result<Vec<Relocation>> {
    let Some(frames) = machine.record(ordinal) else {
        return Ok(Vec::new());
    };
    let mut placed = Vec::new();
    for (index, frame) in frames.iter().enumerate() {
        if let Some(address) =
            machine.address_relocations().iter().find(|relocation| {
                relocation.within == ordinal && relocation.at == frame.operands
            })
        {
            let Some(offset) = stream.operand_wire_offset(OperandSite {
                instruction: index,
                operand: address.operand,
            }) else {
                bail!(InvalidData, "a relocation names no emitted operand")
            };
            placed.push(Relocation {
                addend: 0,
                kind: address.kind,
                name: String::new(),
                offset,
                place_offset: address.origin,
                target: address.target,
                target_index: address.target_index,
                target_offset: address.target_offset,
            });
            continue;
        }
        if let Some(registers) = called_registers(frame.opcode) {
            let Some(offset) = stream.operand_wire_offset(OperandSite {
                instruction: index,
                operand: registers,
            }) else {
                bail!(InvalidData, "a relocation names no emitted operand")
            };
            let Some(called) = machine.relocations().iter().find(|called| {
                called.within == ordinal && called.at == frame.operands
            }) else {
                bail!(
                    InvalidData,
                    "a call is written with no record noted against it"
                )
            };
            let mut spelling = [0_u8; RECORD_NAME_BYTES];
            let name = record_name(called.record, &mut spelling)?;
            placed.push(Relocation {
                addend: 0,
                kind: RelocationKind::PcRelative32,
                name: name.into(),
                offset,
                place_offset: frame.pc,
                target: RelocationTarget::Function,
                target_index: called.record,
                target_offset: 0,
            });
            continue;
        }
        if frame.opcode == Opcode::CallIndirectHost {
            let Some(offset) = stream.operand_wire_offset(OperandSite {
                instruction: index,
                operand: 0,
            }) else {
                bail!(InvalidData, "a relocation names no emitted operand")
            };
            let descriptor = host(machine.operands(frame))?;
            placed.push(Relocation {
                addend: 0,
                kind: RelocationKind::HostCall8,
                name: descriptor.name().into(),
                offset,
                place_offset: frame.pc,
                target: RelocationTarget::Syscall,
                target_index: u32::from(descriptor.id().to_byte()),
                target_offset: 0,
            });
        }
    }
    Ok(placed)
}

/// Answers how many register bytes stand before one call's distance, or
/// [`None`] where the instruction is no direct call.
///
/// The five rows are named because the registry groups them with
/// `Jump`, which carries the same `Target` schema and reaches a step of this
/// very record rather than another record. That is the one thing a name has
/// to say here. How many registers stand before the distance is read off the
/// schema rather than off the opcode, so a call row that changes how many
/// arguments it passes moves this with it. The four record schemas are named
/// one by one because the format names them one by one: the arity was a
/// payload byte once and is a variant now, so a schema this leaves out fails
/// to compile rather than falling to an arm that answered for it.
fn called_registers(opcode: Opcode) -> Option<usize> {
    match opcode {
        Opcode::Call
        | Opcode::Call1
        | Opcode::Call2
        | Opcode::Call3
        | Opcode::Call4
        | ::polyasm_format::operator_rows!() => match opcode.operand_layout() {
            executable::OperandLayout::Record => Some(0),
            executable::OperandLayout::OneRegisterRecord => Some(1),
            executable::OperandLayout::TwoRegistersRecord => Some(2),
            executable::OperandLayout::ThreeRegistersRecord => Some(3),
            executable::OperandLayout::FourRegistersRecord => Some(4),
            _ => None,
        },
        _ => None,
    }
}

/// Answers every host call the written instructions reach, in name order.
///
/// In name order because the format stops at an image whose function names
/// fall out of ascent, and the imports follow the records, whose names are
/// written to sort below every registered host call's.
fn hosts<const REGISTERS: usize, const CODE: usize, const STEPS: usize>(
    machine: &PolyasmMachine<REGISTERS, CODE, STEPS>,
) -> Result<Vec<&'static Descriptor>> {
    let mut reached: Vec<&'static Descriptor> = Vec::new();
    for frame in machine.frames() {
        if frame.opcode != Opcode::CallIndirectHost {
            continue;
        }
        let descriptor = host(machine.operands(frame))?;
        if !reached.iter().any(|held| held.id() == descriptor.id()) {
            reached.push(descriptor);
        }
    }
    reached.sort_unstable_by_key(|descriptor| descriptor.name());
    Ok(reached)
}

/// Answers the descriptor one host-call instruction's operand names.
fn host(operands: &[u8]) -> Result<&'static Descriptor> {
    let Some(id) = operands.first().copied() else {
        bail!(InvalidData, "a host call is written with no ordinal")
    };
    let Some(descriptor) = syscall::by_id(id) else {
        bail!(Unsupported, "no host call is registered as {id}")
    };
    Ok(descriptor)
}

/// Answers the lowest decimal digit of one ordinal.
///
/// A remainder below ten is one byte's worth by construction, so reading it
/// out of the little-endian bytes is lossless where a cast would only
/// truncate.
#[inline]
const fn lowest_decimal_digit(value: u32) -> u8 {
    let [first, ..] = (value % DECIMAL_RADIX).to_le_bytes();
    first
}
