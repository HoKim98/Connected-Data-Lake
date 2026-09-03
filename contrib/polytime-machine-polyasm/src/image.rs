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
//! than a framed byte string, because framing owns a `Vec` and a machine may
//! be hardware. So the frames arrive here and each one is rebuilt through
//! [`InstructionRecord::new`], which refuses an operand string the opcode's
//! own schema has no room for. That check is not decoration: it is the check
//! that has caught operand-layout mistakes in this tree twice, and running it
//! at the boundary where the bytes are produced means every `.poly` this
//! crate emits is validated against the instruction set, instruction by
//! instruction, before anything is asked to decode it.
//!
//! # Every ordinal gets a function, opened or not
//!
//! A call names a record by ordinal, a relocation resolves by index, and the
//! linker refuses a relocation naming an index with no defined body. So every
//! ordinal up to the highest anything named gets a function, and one that is
//! never opened is a body of [`Opcode::Trap`]. That is the honest answer (the
//! record exists and this image cannot run it), and it is what makes a
//! partially placed program a file the linker accepts.
//!
//! # Every host call the image reaches is imported
//!
//! A `CallIndirectHost` carries a syscall id and nothing else, and the loader
//! refuses a program naming a host call the image did not import. The
//! imports are therefore derived from the instructions rather than declared
//! beside them: the frames are scanned, each id is resolved through
//! `polyasm-format`'s own descriptor table, and the descriptor's name and ABI
//! are what the import carries. Nothing here spells a signature.
//!
//! Names ascend. The format refuses an image whose function names do not, so
//! the records take the low indices under a fixed-width upper-case name and
//! the imports follow in name order, which is why [`record_name`] pads.
//!
//! # Two ways in
//!
//! [`encode`] is the whole road from a machine a backend directed. A frontend
//! that lowered through [`crate::body`] has records with real names, a real
//! ABI and read-only data beside them, so it builds its own [`Image`] and
//! borrows only the envelope, through [`envelope`]. Both end in the same
//! bytes written by the same encoders.

use ::alloc::vec::Vec;
use ::polyasm_format::{
    Header, encode_container,
    executable::{
        self, CallingConvention, Function, Image, InstructionRecord,
        InstructionStream, Linkage, Opcode, Relocation, RelocationKind,
        RelocationTarget,
    },
    syscall::{self, Descriptor, PointerWidth},
};
use ::polytime_core::{Result, capability::Capabilities};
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
/// Fixed width and zero padded, because the format refuses an image whose
/// function names do not ascend strictly and only a fixed width makes decimal
/// order and lexicographic order the same order. The caller lends the buffer so
/// that naming a record allocates nothing, which is what lets the name be read
/// at the two places that must agree on it, the function that defines a record
/// and the relocation that calls one.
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
        Err(_) => bail!(InvalidData, "a record name is not one the wire holds"),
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
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "polyasm_container",
    level = tracing::Level::INFO,
    skip(machine, into),
    err(Display),
))]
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
/// Separate from [`container`] because the bytes are what a caller that can
/// allocate actually wants, and copying them into a slice only to copy them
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
/// real names, a real ABI and read-only data beside them, and only it can say
/// what those are. What it should not have to say a second time is the
/// envelope, so this is the half it borrows.
///
/// The entry and the function count are read off the image and never taken as
/// arguments. The linker refuses a header that disagrees with the section it
/// wraps, and the way to be unable to write a disagreement is to have nowhere
/// to write one.
pub fn envelope(built: &Image, memory_bytes: u64) -> Result<Vec<u8>> {
    let section = match executable::encode(built) {
        Err(error) => {
            bail!(InvalidData, "the emitted image does not verify: {error}")
        }
        Ok(section) => section,
    };
    let Ok(functions) = u32::try_from(built.functions().len()) else {
        bail!(
            OutOfMemory,
            "an image carries more records than a container"
        )
    };
    let header =
        Header::new(memory_bytes, built.entry(), functions, NO_SOURCES);
    match encode_container(header, &[], ::core::slice::from_ref(&section)) {
        Err(error) => {
            bail!(InvalidData, "the container does not encode: {error}")
        }
        Ok(bytes) => Ok(bytes),
    }
}

/// Answers the slot width one capability's pointer size names.
///
/// The closed syscall table states no scalar for an address slot, so an image
/// writer has to say which width it is writing, and the capability the machine
/// publishes is the one statement of that in this crate.
fn pointer_width(bits: u32) -> Result<PointerWidth> {
    match u8::try_from(bits)
        .ok()
        .and_then(|bits| PointerWidth::try_from(bits).ok())
    {
        Some(width) => Ok(width),
        None => {
            bail!(InvalidInput, "pointer width {bits} names no PolyASM target")
        }
    }
}

/// Answers the executable image every opened record spells.
///
/// Exposed rather than kept private because it is what a caller assembling a
/// container with sections of its own (a work lifecycle table, say) has to
/// have: the section this crate produces is one of several such a container may
/// carry, and only the caller knows the rest.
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
    let mut built = Image::new(Some(options.entry));
    for ordinal in 0..declared {
        built.push_function(record(machine, options, ordinal)?);
    }
    let width = pointer_width(Capabilities::POLYASM64.pointer_width)?;
    for descriptor in hosts(machine)? {
        built.push_function(Function::syscall(
            descriptor.name(),
            CallingConvention::Fast,
            descriptor
                .params()
                .iter()
                .map(|slot| slot.at(width))
                .collect(),
            descriptor
                .returns()
                .iter()
                .map(|slot| slot.at(width))
                .collect(),
            descriptor.id().to_byte(),
        ));
    }
    Ok(built)
}

/// Answers how many records the image has to define.
///
/// One past the highest ordinal anything named, which is not the same as how
/// many are opened: a call may name a record this machine never wrote, and
/// the image still has to carry a defined body at that index for the
/// relocation to resolve.
fn declared<const REGISTERS: usize, const CODE: usize, const STEPS: usize>(
    machine: &PolyasmMachine<REGISTERS, CODE, STEPS>,
) -> Result<u32> {
    let mut declared = 0_u32;
    let named = machine
        .opened()
        .iter()
        .map(|opened| opened.record)
        .chain(machine.relocations().iter().map(|called| called.record));
    for ordinal in named {
        let Some(past) = ordinal.checked_add(1) else {
            bail!(OutOfMemory, "a record is named at an ordinal with no next")
        };
        declared = declared.max(past);
    }
    if declared == 0 {
        bail!(InvalidInput, "an image with no record cannot be entered")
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
        return Ok(Function::defined(
            name,
            Linkage::Export,
            CallingConvention::Fast,
            Vec::new(),
            Vec::new(),
            options.record_align,
            refusal()?,
            Vec::new(),
        ));
    };
    let mut records = Vec::with_capacity(frames.len());
    for frame in frames {
        let operands = machine.operands(frame).to_vec();
        match InstructionRecord::new(
            frame.opcode,
            frame.advance,
            frame.operand_offset,
            operands,
        ) {
            Err(error) => bail!(
                InvalidData,
                "{:?} carries {} operand bytes, which the instruction set \
                 does not frame: {error}",
                frame.opcode,
                frame.operand_len
            ),
            Ok(record) => records.push(record),
        }
    }
    let stream = match InstructionStream::new(&records) {
        Err(error) => {
            bail!(InvalidData, "record {ordinal} does not frame: {error}")
        }
        Ok(stream) => stream,
    };
    let relocations = relocations(machine, ordinal, &stream)?;
    Ok(Function::defined(
        name,
        Linkage::Export,
        CallingConvention::Fast,
        Vec::new(),
        Vec::new(),
        options.record_align,
        stream,
        relocations,
    ))
}

/// Answers the body of a record nothing opened.
///
/// One refusal and nothing else. A body that fell through to the next
/// record's first instruction would be worse than one that stops, and an
/// empty body is not a body the format accepts.
fn refusal() -> Result<InstructionStream> {
    let Ok(record) = InstructionRecord::new(
        Opcode::Trap,
        OPERAND_OFFSET,
        OPERAND_OFFSET,
        Vec::new(),
    ) else {
        bail!(InvalidData, "a refusal does not frame")
    };
    match InstructionStream::new(&[record]) {
        Err(error) => bail!(InvalidData, "a refusal does not frame: {error}"),
        Ok(stream) => Ok(stream),
    }
}

/// Answers every relocation one record's instructions leave to the linker.
///
/// Derived by walking the record's own frames rather than by collecting notes
/// as they are made, because the format demands that a function's
/// relocations ascend by offset and never overlap: a walk in instruction
/// order gives that ordering for free, where a note list would have to be
/// sorted and then checked.
///
/// A relocation is placed against the instruction it belongs to and not against
/// the byte its operand occupies, because that is what a pc-relative distance
/// is resolved against, the decoder adds what the linker wrote to the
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
        let Some(offset) = stream.operand_wire_offset(index, 0) else {
            bail!(InvalidData, "a relocation names no emitted operand")
        };
        match frame.opcode {
            Opcode::Call => {
                let Some(called) =
                    machine.relocations().iter().find(|called| {
                        called.within == ordinal && called.at == frame.operands
                    })
                else {
                    bail!(
                        InvalidData,
                        "a call is written with no record noted against it"
                    )
                };
                let mut spelling = [0_u8; RECORD_NAME_BYTES];
                let name = record_name(called.record, &mut spelling)?;
                placed.push(Relocation::new(
                    offset,
                    frame.pc,
                    RelocationKind::PcRelative32,
                    RelocationTarget::Function,
                    name,
                    0,
                    called.record,
                    0,
                ));
            }
            Opcode::CallIndirectHost => {
                let descriptor = host(machine.operands(frame))?;
                placed.push(Relocation::new(
                    offset,
                    frame.pc,
                    RelocationKind::HostCall8,
                    RelocationTarget::Syscall,
                    descriptor.name(),
                    0,
                    u32::from(descriptor.id().to_byte()),
                    0,
                ));
            }
            _ => {}
        }
    }
    Ok(placed)
}

/// Answers every host call the written instructions reach, in name order.
///
/// In name order because the format refuses an image whose function names do
/// not ascend, and the imports follow the records, whose names are written to
/// sort below every registered host call's.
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
