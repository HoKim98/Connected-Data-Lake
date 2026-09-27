//! PolyASM-owned portable executable model, codec and translation boundary.

extern crate alloc;

mod opcode;

use alloc::{string::String, vec::Vec};

pub use self::opcode::{Opcode, OperandLayout};
pub use crate::consts::{
    ATOMIC_SPELLINGS, FIRST_ATOMIC_OPCODE, FLOAT_ARGUMENT_REGISTERS,
    FLOATING_REGISTERS, INTEGER_ARGUMENT_REGISTERS, INTEGER_REGISTERS,
    LAST_ATOMIC_OPCODE, NO_ENTRY, NO_STRUCT_SIZE, NO_SYSCALL_ID,
    NO_TARGET_INDEX, PACKED_REGISTER_BITS, PACKED_REGISTER_MASK,
    PACKED_REGISTERS, PACKED_SHIFT_AMOUNT_MASK, REGISTER_SET_WIDTH,
    STACK_POINTER, STACK_SLOT_BYTES, TRANSFER_BYTES, VECTOR_ARGUMENT_REGISTERS,
};
use crate::{
    Section, SectionKind,
    consts::{
        ABI_PARAM_BYTES, DATA_HEADER_BYTES, FRAME_HEADER_BYTES,
        FUNCTION_HEADER_BYTES, HEADER_BYTES, PXE2_MAGIC,
        RELOCATION_HEADER_BYTES,
    },
    error::{Error, ErrorKind},
    ir::{Architecture, Attributes, Request},
    result::Result,
};

stable_enum! {
    /// A scalar type in the public PolyASM executable ABI.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum ScalarType: u8 {
        I8 = 0x11, I16 = 0x12, I32 = 0x13, I64 = 0x14, I128 = 0x15,
        F16 = 0x16, F32 = 0x17, F64 = 0x18, F128 = 0x19
    }
    from_byte(u8), "Decodes one PolyASM scalar ABI tag.",
    to_byte() -> u8, "Encodes one PolyASM scalar ABI tag."

    /// Integer extension at a public PolyASM ABI boundary.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Extension: u8 { None = 0x20, Unsigned = 0x21, Signed = 0x22 }
    from_byte(u8), "Decodes one PolyASM ABI extension tag.",
    to_byte() -> u8, "Encodes one PolyASM ABI extension tag."

    /// Purpose of one public PolyASM ABI value.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Purpose: u8 {
        Normal = 0x30, StructArgument = 0x31,
        StructReturn = 0x32, VmContext = 0x33
    }
    from_byte(u8), "Decodes one PolyASM ABI purpose tag.",
    to_byte() -> u8, "Encodes one PolyASM ABI purpose tag."

    /// Link visibility carried by the PolyASM executable model.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Linkage: u8 {
        Import = 0x40, Local = 0x41, Hidden = 0x42,
        Preemptible = 0x43, Export = 0x44
    }
    from_byte(u8), "Decodes one PolyASM executable linkage tag.",
    to_byte() -> u8, "Encodes one PolyASM executable linkage tag."

    /// Calling convention at a PolyASM portable boundary.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum CallingConvention: u8 {
        Fast = 0x50, Cold = 0x51, Tail = 0x52, SystemV = 0x53
    }
    from_byte(u8), "Decodes one PolyASM calling-convention tag.",
    to_byte() -> u8, "Encodes one PolyASM calling-convention tag."

    /// Relocation encoding owned by the public PolyASM executable.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum RelocationKind: u8 {
        Absolute32 = 0x60, Absolute64 = 0x61,
        PcRelative32 = 0x62, HostCall8 = 0x63
    }
    from_byte(u8), "Decodes one PolyASM relocation encoding.",
    to_byte() -> u8, "Encodes one PolyASM relocation encoding."

    /// Relocation target namespace owned by the PolyASM executable.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum RelocationTarget: u8 {
        Function = 0x70, Data = 0x71,
        Syscall = 0x72, FunctionOffset = 0x73
    }
    from_byte(u8), "Decodes one PolyASM relocation target namespace.",
    to_byte() -> u8, "Encodes one PolyASM relocation target namespace."

    /// Explicit byte order of a PolyASM executable memory operation.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum ByteOrder: u8 { Little = 0, Big = 1 }
    from_byte(u8), "Decodes a PolyASM executable byte order.",
    to_byte() -> u8, "Encodes a PolyASM executable byte order."

    /// Closed atomic operation set of the PolyASM executable ISA.
    ///
    /// The declaration order is the wire order: the registry lays the atomics
    /// out operation-major in exactly this sequence, seven spellings each, so
    /// [`AtomicOperation::from_opcode`] recovers an operation by dividing the
    /// run. See [`AtomicSpelling`] for the order within one operation.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum AtomicOperation: u8 {
        Load = 0, Store = 1, CompareAndSwap = 2, Add = 3, Sub = 4,
        And = 5, Nand = 6, Or = 7, Xor = 8, Exchange = 9,
        SignedMin = 10, SignedMax = 11, UnsignedMin = 12, UnsignedMax = 13
    }
    from_byte(u8), "Decodes a PolyASM executable atomic operation.",
    to_byte() -> u8, "Encodes a PolyASM executable atomic operation."

    /// Atomic width and explicit byte order in the PolyASM executable ISA.
    ///
    /// The declaration order is the wire order and is load-bearing: the
    /// registry lays each atomic operation out as these seven spellings in
    /// exactly this sequence, and [`AtomicSpelling::from_opcode`] recovers a
    /// spelling by dividing that run. The sequence is **ascending width with
    /// little-endian before big** and is deliberately not alphabetical, which
    /// is the shape a consumer building its own table is most likely to reach
    /// for; a table in alphabetical order indexed by this numbering pairs
    /// every operation with the wrong width and nothing at run time notices.
    /// A consumer should name the opcode of each pair rather than compute it.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum AtomicSpelling: u8 {
        I8 = 0, I16Little = 1, I16Big = 2, I32Little = 3,
        I32Big = 4, I64Little = 5, I64Big = 6
    }
    from_byte(u8), "Decodes a PolyASM executable atomic spelling.",
    to_byte() -> u8, "Encodes a PolyASM executable atomic spelling."
}

/// A declared absolute dot-product error budget of
/// `2^-gamma_exponent * sum(abs(input_i * weight_i))` for finite inputs.
/// This request travels with the function body. Device admission derives an
/// independent bound from the decoded body and the selected arithmetic path.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ApproximateDot {
    gamma_exponent: u8,
}

impl ApproximateDot {
    /// Build the FP32-accumulator contract expressed by a negative power of 2.
    #[inline]
    pub const fn fp32(gamma_exponent: u8) -> Option<Self> {
        if gamma_exponent == 0 || gamma_exponent > 127 {
            None
        } else {
            Some(Self { gamma_exponent })
        }
    }

    /// Exponent in the requested error multiplier `2^-gamma_exponent`.
    #[inline]
    pub const fn gamma_exponent(self) -> u8 {
        self.gamma_exponent
    }

    /// Dot-product accumulation type declared by this contract.
    #[inline]
    pub const fn accumulator(self) -> ScalarType {
        ScalarType::F32
    }
}

/// What the wire writes where a data object asks no alignment of a placement.
///
/// Zero, which is the one figure no object can be asking for: an alignment is
/// a modulus and zero is not one. The in-memory type is [`Option<u32>`] and
/// this spelling exists only between the encoder and the decoder, so a reader
/// that takes the field as a number never sees a modulus it cannot divide by.
const NO_ALIGNMENT: u32 = 0;

/// One typed value in the public PolyASM executable ABI.
impl ScalarType {
    /// Answers how many bits one value of this scalar occupies.
    ///
    /// The registry names nine scalars and stated the width of none of them,
    /// which is the same absence [`crate::width::Extension`] documents one
    /// level down: a tag a consumer can only read the width of by reading the
    /// *number in its name*. So `polytime-core` wrote `0xff`, `0xffff` and
    /// `0xffff_ffff` beside its own copy of this match, and those three masks
    /// and this tag were two statements free to drift.
    ///
    /// Every arm answers, including the two 128-bit spellings: how wide a
    /// value is and whether it fits one register are different questions, and
    /// [`ScalarType::narrowed`] is where the second one is asked.
    #[inline]
    #[must_use]
    pub const fn bits(self) -> u32 {
        match self {
            Self::I8 => 8,
            Self::I16 | Self::F16 => 16,
            Self::I32 | Self::F32 => 32,
            Self::I64 | Self::F64 => 64,
            Self::I128 | Self::F128 => 128,
        }
    }

    /// Answers how many bytes one value of this scalar occupies.
    ///
    /// [`ScalarType::bits`] over the bits one byte holds, so the two are one
    /// statement and a scalar added at a new width is written down once.
    ///
    /// [`crate::answer::scalar_bytes`] was the first statement of these
    /// widths and stood alone until `bits` arrived beside it; from that
    /// moment the format carried the same table twice, in two modules, free
    /// to be edited apart. It reads this now.
    #[inline]
    #[must_use]
    pub const fn bytes(self) -> u32 {
        self.bits() / u8::BITS
    }

    /// Answers one value cut to this scalar's width, where it names one
    /// register.
    ///
    /// Absent for the two 128-bit spellings, which name no single register
    /// and so have no canonical form in a `u64` at all. That absence is an
    /// [`Option`] rather than a value nobody chose, because every caller
    /// refuses those widths for a reason of its own and each is better placed
    /// than this to say which.
    ///
    /// The cut is [`crate::width::Extension`]'s and not a mask written here.
    /// A scalar narrower than the register names an unsigned extension at its
    /// own width — a caller may leave anything above an ABI argument, so the
    /// canonical form is the argument masked to it and never sign-filled —
    /// and a scalar at the register's width is already canonical. The two
    /// 128-bit spellings name neither and that is the absence.
    #[inline]
    #[must_use]
    pub const fn narrowed(self, value: u64) -> Option<u64> {
        let bits = self.bits();
        if let Some(carried) = crate::width::Extension::narrower(bits, false) {
            return Some(carried.narrowed(value));
        }
        match bits == crate::width::Width::Whole.bits() {
            true => Some(value),
            false => None,
        }
    }
}

/// The fields are public and the caller writes the literal. A constructor
/// took the four of them in an order the caller had to remember, and two of
/// them — the extension and the purpose — are the kind of value a caller
/// picks from a short closed list, so a call with the pair transposed was a
/// well-formed ABI that widened the wrong argument.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AbiParam {
    /// How a value narrower than a register reaches the width it is used at.
    pub extension: Extension,

    /// What role the value plays in the call.
    pub purpose: Purpose,

    /// How many bytes the aggregate occupies, where the value is one.
    pub struct_size: Option<u32>,

    /// The scalar the value is spelled as.
    pub ty: ScalarType,
}

impl AbiParam {
    /// The ordinary value: no extension, no aggregate, nothing special asked.
    ///
    /// One argument, and the type of it says which one, so this is not a
    /// spelling anybody can get the order of wrong.
    #[inline]
    pub const fn normal(ty: ScalarType) -> Self {
        Self {
            extension: Extension::None,
            purpose: Purpose::Normal,
            struct_size: None,
            ty,
        }
    }
}

/// One closed relocation over PolyASM instruction operands or data bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// The number added to the resolved address before it is written.
    pub addend: i64,

    /// How the resolved address is written into the field.
    pub kind: RelocationKind,

    /// The symbol this relocation resolves against.
    pub name: String,

    /// Where in the carrier's bytes the field this relocation writes begins.
    pub offset: u32,

    /// Where in the placement the field this relocation writes begins.
    pub place_offset: u32,

    /// Which namespace [`Relocation::target_index`] indexes.
    pub target: RelocationTarget,

    /// Which record of [`Relocation::target`] this relocation resolves to.
    pub target_index: u32,

    /// How far into the target record the resolved address lands.
    pub target_offset: u32,
}

impl AtomicOperation {
    /// Answers which atomic operation one opcode is, or `None` for a row that
    /// is no atomic.
    ///
    /// Read off the row's own memory declaration, which names the operation
    /// where the row is written. It used to be read off the tag: the atomics
    /// sit in one run laid out operation-major, so dividing the distance from
    /// the run's first tag by the number of spellings recovered the
    /// operation. That is an answer built out of the *order* of the numbering
    /// and out of the run staying whole — a row inserted anywhere in it moves
    /// every answer below, and nothing says so. The declaration moves with
    /// the row.
    #[inline]
    pub const fn from_opcode(opcode: Opcode) -> Option<Self> {
        match opcode.access() {
            Some(access) => access.atomic,
            None => None,
        }
    }
}

impl AtomicSpelling {
    #[inline]
    pub const fn from_opcode(opcode: Opcode) -> Option<Self> {
        let index = match atomic_index(opcode) {
            Some(index) if !matches!(opcode, Opcode::AtomicFence) => index,
            _ => return None,
        };
        match u8::try_from(index % ATOMIC_SPELLINGS) {
            Ok(spelling) => Self::from_byte(spelling),
            Err(_) => None,
        }
    }

    #[inline]
    pub const fn byte_order(self) -> Option<ByteOrder> {
        match self {
            Self::I8 => None,
            Self::I16Little | Self::I32Little | Self::I64Little => {
                Some(ByteOrder::Little)
            }
            Self::I16Big | Self::I32Big | Self::I64Big => Some(ByteOrder::Big),
        }
    }

    #[inline]
    pub const fn bytes(self) -> usize {
        match self {
            Self::I8 => 1,
            Self::I16Little | Self::I16Big => 2,
            Self::I32Little | Self::I32Big => 4,
            Self::I64Little | Self::I64Big => 8,
        }
    }
}

/// One independently framed PolyASM instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Instruction<'a> {
    advance: u16,
    opcode: Opcode,
    operand_offset: u16,
    operands: &'a [u8],
    requested: Request,
}

/// One owned instruction supplied by the compiler-private translation inlet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstructionRecord {
    /// How many bytes this record's frame spends, header and operands
    /// together.
    pub advance: u16,

    /// Which instruction this record spells.
    pub opcode: Opcode,

    /// How far into the frame this record's operands begin.
    pub operand_offset: u16,

    /// The operand bytes this record's opcode reads.
    pub operands: Vec<u8>,
}

/// One operand byte of one framed instruction, named by both halves.
///
/// **The two were adjacent `usize` parameters.** A relocation asks where an
/// operand byte landed so it may write an address there, and a call with the
/// halves the wrong way round answers the offset of some other instruction's
/// operand — an offset inside the stream, so nothing refuses it and the
/// address is written over whatever sits there.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperandSite {
    /// The framed instruction, by its index in the stream.
    pub instruction: usize,

    /// The byte within that instruction's own operands.
    pub operand: usize,
}

/// Canonical encoding of owned PolyASM instruction records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstructionStream {
    bytes: Vec<u8>,
    code_size: u32,
    operand_starts: Vec<u32>,
}

impl InstructionStream {
    /// Encodes a sequence and retains each frame's operand start for
    /// relocation.
    ///
    /// Named for what it checks rather than for making one: it refuses a
    /// record whose declared advance does not cover the operands it carries,
    /// so the answer is a stream that encodes or a refusal, never a stream
    /// standing for one.
    pub fn try_encoded(records: &[InstructionRecord]) -> Result<Self> {
        let mut bytes = Vec::new();
        let mut code_size = 0_u32;
        let mut operand_starts = Vec::with_capacity(records.len());
        for record in records {
            if record.advance == 0
                || usize::from(record.operand_offset) + record.operands.len()
                    != usize::from(record.advance)
                || operand_len(record.opcode, &record.operands)?
                    != record.operands.len()
            {
                return Err(Error::module(ErrorKind::InvalidSection));
            }
            bytes.extend_from_slice(&record.opcode.tag().to_le_bytes());
            bytes.extend_from_slice(
                &u16_len(record.operands.len())?.to_le_bytes(),
            );
            bytes.extend_from_slice(&record.advance.to_le_bytes());
            bytes.extend_from_slice(&record.operand_offset.to_le_bytes());
            bytes.extend_from_slice(&0_u16.to_le_bytes());
            operand_starts.push(u32_len(bytes.len())?);
            bytes.extend_from_slice(&record.operands);
            code_size = code_size
                .checked_add(u32::from(record.advance))
                .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?;
        }
        verify_frames(&bytes, code_size)?;
        Ok(Self {
            bytes,
            code_size,
            operand_starts,
        })
    }

    /// Maps one record-local operand byte into canonical wire storage.
    #[inline]
    pub fn operand_wire_offset(&self, at: OperandSite) -> Option<u32> {
        let start = *self.operand_starts.get(at.instruction)?;
        start.checked_add(u32::try_from(at.operand).ok()?)
    }

    /// Returns the canonical framed bytes produced by this builder.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the virtual code length advanced by the framed instructions.
    #[inline]
    pub const fn code_size(&self) -> u32 {
        self.code_size
    }
}

impl<'a> Instruction<'a> {
    #[inline]
    pub const fn advance(self) -> u16 {
        self.advance
    }

    #[inline]
    pub const fn opcode(self) -> Opcode {
        self.opcode
    }

    #[inline]
    pub const fn operand_offset(self) -> u16 {
        self.operand_offset
    }

    #[inline]
    pub const fn operands(self) -> &'a [u8] {
        self.operands
    }

    /// Untrusted placement request attached to this exact call instruction.
    /// Every other opcode carries [`Request::NONE`].
    #[inline]
    pub const fn requested(self) -> Request {
        self.requested
    }
}

/// Iterator over verified instruction frames.
#[derive(Clone, Debug)]
pub struct Instructions<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Iterator for Instructions<'a> {
    type Item = Instruction<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.position == self.bytes.len() {
            return None;
        }
        let start = self.position;
        let operands_start = start.checked_add(FRAME_HEADER_BYTES)?;
        let header: [u8; FRAME_HEADER_BYTES] =
            self.bytes.get(start..operands_start).and_then(|header| {
                <[u8; FRAME_HEADER_BYTES]>::try_from(header).ok()
            })?;
        let [
            tag_low,
            tag_high,
            length_low,
            length_high,
            advance_low,
            advance_high,
            offset_low,
            offset_high,
            request_property,
            request_architecture,
        ] = header;
        let opcode = Opcode::from_tag(u16::from_le_bytes([tag_low, tag_high]))?;
        let operands_len =
            usize::from(u16::from_le_bytes([length_low, length_high]));
        let advance = u16::from_le_bytes([advance_low, advance_high]);
        let operand_offset = u16::from_le_bytes([offset_low, offset_high]);
        let end = operands_start.checked_add(operands_len)?;
        let operands = self.bytes.get(operands_start..end)?;
        let requested = Request::from_requested_bytes([
            request_property,
            request_architecture,
        ])?;
        self.position = end;
        Some(Instruction {
            advance,
            opcode,
            operand_offset,
            operands,
            requested,
        })
    }
}

/// One function in a PolyASM executable image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    alignment: u32,
    approximate_dot: Option<ApproximateDot>,
    call_conv: CallingConvention,
    code: Vec<u8>,
    code_size: u32,
    linkage: Linkage,
    name: String,
    params: Vec<AbiParam>,
    relocations: Vec<Relocation>,
    /// The offload request this record carries, as the producer wrote it.
    requested: Request,
    returns: Vec<AbiParam>,
    syscall_id: Option<u8>,
}

/// What one defined function is built out of.
///
/// Eight facts, two of them a `Vec<AbiParam>` standing next to another
/// `Vec<AbiParam>`. Handed over as positions, a call that put the returns
/// where the parameters go builds a function whose signature is inverted; it
/// encodes, it links, and the first caller to reach it reads the wrong slots.
/// One test in this tree passed the same `vec![AbiParam::normal(I64)]` to
/// both, so the swap was not even visible in the source. Named, it is a
/// different sentence and the compiler reads it.
#[derive(Clone, Debug)]
pub struct DefinedFunction {
    /// What the record's placement must be a multiple of.
    pub alignment: u32,

    /// How the function passes arguments and answers.
    pub call_conv: CallingConvention,

    /// Whether the name leaves this image.
    pub linkage: Linkage,

    /// The name the function is linked under.
    pub name: String,

    /// What the function is handed, slot by slot.
    pub params: Vec<AbiParam>,

    /// What the encoded body still needs bound.
    pub relocations: Vec<Relocation>,

    /// What the function answers, slot by slot.
    pub returns: Vec<AbiParam>,

    /// The framed instructions the function runs.
    pub stream: InstructionStream,
}

/// What one registered host-operation import is built out of.
///
/// Named for the reason [`DefinedFunction`] is: `params` and `returns` are
/// one type twice.
#[derive(Clone, Debug)]
pub struct SyscallFunction {
    /// How the host operation passes arguments and answers.
    pub call_conv: CallingConvention,

    /// The name the import is linked under.
    pub name: String,

    /// What the host operation is handed, slot by slot.
    pub params: Vec<AbiParam>,

    /// What the host operation answers, slot by slot.
    pub returns: Vec<AbiParam>,

    /// Which registered host operation this import names.
    pub syscall_id: u8,
}

impl Function {
    /// Attach an untrusted target wish to a direct call at a record-local PC.
    /// The source compiler or post-link optimizer supplies the call location;
    /// the runtime still proves the callee before honoring this request.
    pub fn request_call_site(
        &mut self,
        pc: u32,
        requested: impl Into<Request>,
    ) -> bool {
        let mut frame = 0_usize;
        let mut current_pc = 0_u32;
        while frame < self.code.len() {
            let Some(header) = self.code.get(frame..frame + FRAME_HEADER_BYTES) else {
                return false;
            };
            let opcode = Opcode::from_tag(u16::from_le_bytes([header[0], header[1]]));
            let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
            let advance = u32::from(u16::from_le_bytes([header[4], header[5]]));
            if current_pc == pc {
                if !opcode.is_some_and(direct_call_opcode) {
                    return false;
                }
                let requested = requested.into();
                let existing = Request::from_requested_bytes([
                    self.code[frame + 8],
                    self.code[frame + 9],
                ]);
                if existing.is_none_or(|existing| {
                    !existing.is_none() && existing != requested
                }) {
                    return false;
                }
                let [property, architecture] = requested.to_requested_bytes();
                self.code[frame + 8] = property;
                self.code[frame + 9] = architecture;
                return true;
            }
            let Some(next_frame) = frame.checked_add(FRAME_HEADER_BYTES + size) else {
                return false;
            };
            let Some(next_pc) = current_pc.checked_add(advance) else {
                return false;
            };
            frame = next_frame;
            current_pc = next_pc;
        }
        false
    }

    /// Creates a defined function over independently framed instructions.
    #[must_use]
    pub fn defined(function: DefinedFunction) -> Self {
        let DefinedFunction {
            alignment,
            call_conv,
            linkage,
            name,
            params,
            relocations,
            returns,
            stream,
        } = function;
        Self {
            alignment,
            approximate_dot: None,
            call_conv,
            code: stream.bytes,
            code_size: stream.code_size,
            linkage,
            name,
            params,
            relocations,
            requested: Request::NONE,
            returns,
            syscall_id: None,
        }
    }

    /// Creates one registered host-operation import.
    #[must_use]
    pub fn syscall(function: SyscallFunction) -> Self {
        let SyscallFunction {
            call_conv,
            name,
            params,
            returns,
            syscall_id,
        } = function;
        Self {
            alignment: 1,
            approximate_dot: None,
            call_conv,
            code: Vec::new(),
            code_size: 0,
            linkage: Linkage::Import,
            name,
            params,
            relocations: Vec::new(),
            requested: Request::NONE,
            returns,
            syscall_id: Some(syscall_id),
        }
    }

    #[inline]
    pub const fn alignment(&self) -> u32 {
        self.alignment
    }

    /// Answers what this record claims of itself.
    ///
    /// The offload request the producer wrote, and nothing more. A record is
    /// built claiming nothing and the claims are set afterwards through
    /// [`Function::request`], which is what keeps a definition to the facts a
    /// producer always has: a body has a name, a signature and a stream
    /// whatever made it, and it has a request only where something asked for
    /// one.
    ///
    /// **Nothing here is trusted.** Whoever produced the image wrote these
    /// bits and whoever holds the file may rewrite them, so a reader may
    /// weigh them when deciding which machines are worth trying and may never
    /// read them as evidence that the record satisfies anything.
    #[inline]
    pub const fn attributes(&self) -> Attributes {
        self.requested.property()
    }

    /// Returns the untrusted numerical request attached to this body.
    /// The host proves the decoded instructions and the target bound again.
    #[inline]
    pub const fn approximate_dot(&self) -> Option<ApproximateDot> {
        self.approximate_dot
    }

    /// Attach a compiler-derived numerical request to this function value.
    /// This binds the contract when the function is built, before its linker
    /// name or ordinal is assigned.
    #[inline]
    pub fn with_approximate_dot(mut self, contract: ApproximateDot) -> Self {
        self.approximate_dot = Some(contract);
        self
    }

    /// Answers the target this record's request names, absent where it names
    /// none.
    ///
    /// The other half of [`Function::attributes`], and the half that says
    /// *where* rather than *what*. A record built by a producer that was
    /// asked nothing answers `None`, which is the same answer a record whose
    /// guest named no target gives: a reader may only narrow what it is
    /// willing to try, so the two collapsing costs it a machine it would have
    /// weighed and never a machine it would have refused.
    #[inline]
    pub const fn architecture(&self) -> Option<Architecture> {
        self.requested.architecture()
    }

    /// Answers this record's whole offload request.
    ///
    /// Both halves at once, which is how they were written and how a reader
    /// that is about to weigh machines wants them.
    #[inline]
    pub const fn requested(&self) -> Request {
        self.requested
    }

    #[inline]
    pub const fn call_conv(&self) -> CallingConvention {
        self.call_conv
    }

    #[inline]
    pub fn code(&self) -> &[u8] {
        &self.code
    }

    #[inline]
    pub const fn code_size(&self) -> u32 {
        self.code_size
    }

    #[inline]
    pub const fn is_defined(&self) -> bool {
        self.syscall_id.is_none()
    }

    #[inline]
    pub fn instructions(&self) -> Instructions<'_> {
        Instructions {
            bytes: &self.code,
            position: 0,
        }
    }

    #[inline]
    pub const fn linkage(&self) -> Linkage {
        self.linkage
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[inline]
    pub fn params(&self) -> &[AbiParam] {
        &self.params
    }

    #[inline]
    pub fn relocations(&self) -> &[Relocation] {
        &self.relocations
    }

    #[inline]
    pub fn returns(&self) -> &[AbiParam] {
        &self.returns
    }

    /// Writes one offload request onto this record.
    ///
    /// The whole of what the guest's compile-time marker leaves behind: the
    /// marker proves `Always<P, Arch>` while the guest is compiled and then
    /// disappears, and this is the one place what it proved and what it was
    /// asked for are written into the image so a host that never saw that
    /// source can read them.
    ///
    /// Takes anything a request can be made from, so a producer holding only
    /// claims states them and a producer holding a guest's whole marker
    /// states both halves, through one method rather than two that could
    /// disagree about where the bytes go.
    ///
    /// It replaces rather than accumulates, because a request is the complete
    /// thing a producer says about one body, and a second call stating less
    /// of it is the producer correcting itself and not a producer withdrawing
    /// one bit while another stage holds the rest.
    #[inline]
    pub fn request(&mut self, requested: impl Into<Request>) {
        self.requested = requested.into();
    }

    #[inline]
    pub const fn syscall_id(&self) -> Option<u8> {
        self.syscall_id
    }
}

/// One initialized data object in a PolyASM executable image.
#[derive(Clone, Debug, PartialEq, Eq)]
/// **The fields are public and there is no constructor.** `writable` and
/// `tls` were adjacent `bool` parameters of a `Data::new`, so a call with
/// them the wrong way round compiled and placed a thread-local object in
/// read-only storage — an image that links, loads, and gives every thread
/// the same copy of what each was to have its own of.
pub struct Data {
    /// The alignment this object asks of a placement, absent where it asks
    /// for none.
    ///
    /// An imported boundary names an address and carries no bytes, so it
    /// constrains nothing about where a placement puts it, and a figure
    /// written there would be this object asking for padding on behalf of
    /// storage it does not have.
    pub alignment: Option<u32>,

    /// The bytes this object is initialized with.
    pub bytes: Vec<u8>,

    /// How this object is linked.
    pub linkage: Linkage,

    /// The symbol this object is placed on.
    pub name: String,

    /// The relocations this object's bytes carry.
    pub relocations: Vec<Relocation>,

    /// Whether each thread gets its own copy.
    pub tls: bool,

    /// Whether the placement may be written to.
    pub writable: bool,
}

/// A verified, fully PolyASM-owned portable executable image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    data: Vec<Data>,
    entry: Option<u32>,
    functions: Vec<Function>,
}

impl Image {
    /// Carries a source numerical request onto one compiler-resolved body.
    /// The request remains untrusted until target admission proves the body.
    pub fn annotate_approximate_dot(
        &mut self,
        name: &str,
        contract: ApproximateDot,
    ) -> bool {
        let Some(function) = self.functions.iter_mut().find(|function| function.name == name)
        else {
            return false;
        };
        if function.approximate_dot.is_some_and(|existing| existing != contract) {
            return false;
        }
        function.approximate_dot = Some(contract);
        true
    }

    /// Attach a call-site request using the caller's linked record name and
    /// its record-local instruction PC. This preserves one target wish per
    /// call, including callers that invoke the same callee for different work.
    pub fn request_call_site(
        &mut self,
        caller: &str,
        pc: u32,
        requested: impl Into<Request>,
    ) -> bool {
        self.functions
            .iter_mut()
            .find(|function| function.name() == caller)
            .is_some_and(|function| function.request_call_site(pc, requested))
    }

    /// An executable image holding no function and no data, with one entry
    /// record index.
    #[inline]
    pub const fn empty(entry: Option<u32>) -> Self {
        Self {
            data: Vec::new(),
            entry,
            functions: Vec::new(),
        }
    }

    #[inline]
    pub fn push_data(&mut self, data: Data) {
        self.data.push(data)
    }

    #[inline]
    pub fn push_function(&mut self, function: Function) {
        self.functions.push(function)
    }

    /// Answers the record a run begins at, absent where this image names no
    /// entry.
    ///
    /// An `Option` rather than [`NO_ENTRY`], which is the encoding's spelling
    /// and stops at the codec: every reader of this is about to index the
    /// function table by what it answers, and a reserved ordinal handed to
    /// one of them is a lookup into whatever sits at the end of the table.
    #[inline]
    pub const fn entry(&self) -> Option<u32> {
        self.entry
    }

    #[inline]
    pub fn functions(&self) -> &[Function] {
        &self.functions
    }

    /// Writes one offload request onto the record linked under `name`, and
    /// answers whether a record carried that name.
    ///
    /// This is how a request reaches a finished image. The guest states which
    /// body it wants moved and where, in its own source, as a call the
    /// compiler either proves or refuses; the proof settles while the guest
    /// is compiled and the call itself lowers to nothing. So the request is
    /// written here, onto the record the linker gave that body's name, and it
    /// travels from then on as two bytes of the record: the claims at offset
    /// 5 and the architecture at offset 6. An [`Attributes`] handed here is
    /// the request that claims it and names no target, which is what a
    /// producer with claims and no target writes.
    ///
    /// A `bool` rather than a refusal because naming a body an image does not
    /// define is an ordinary answer to give: an image is asked about a name
    /// precisely when the asker does not know whether it is there.
    pub fn request_offload(
        &mut self,
        name: &str,
        requested: impl Into<Request>,
    ) -> bool {
        let Some(function) = self
            .functions
            .iter_mut()
            .find(|function| function.name() == name)
        else {
            return false;
        };
        function.request(requested.into());
        true
    }

    #[inline]
    pub fn data(&self) -> &[Data] {
        &self.data
    }

    /// Answers the pointer width every registered import of this image agrees
    /// on, and nothing where they answer differently from one another.
    ///
    /// Verification asks this to settle whether the image belongs to a target
    /// at all, and a linker asks it again to spell the ABI of the entries the
    /// guest publishes. Both read the one rule stated in
    /// `image_pointer_width`, so an image and the entries linked out of it
    /// are held to the same width.
    #[inline]
    pub fn pointer_width(&self) -> Option<crate::syscall::PointerWidth> {
        self::image_pointer_width(self)
    }
}

/// Encodes one verified PolyASM executable in its independent namespaces.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "encode_executable",
    level = tracing::Level::INFO,
    skip(image),
    err(Display),
))]
pub fn encode(image: &Image) -> Result<Section> {
    verify(image)?;
    let function_count = u32_len(image.functions().len())?;
    let data_count = u32_len(image.data().len())?;
    let mut writer = Writer::default();
    writer.bytes(&PXE2_MAGIC);
    writer.u32(function_count);
    writer.u32(data_count);
    writer.u32(image.entry().unwrap_or(NO_ENTRY));
    if writer.0.len() != HEADER_BYTES {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    for (record, function) in image.functions().iter().enumerate() {
        encode_function(&mut writer, function, record)?;
    }
    for data in image.data() {
        encode_data(&mut writer, data)?;
    }
    Ok(Section::standardized(
        SectionKind::PolytimeExecutable,
        writer.0,
    ))
}

/// Decodes one PolyASM executable section, refusing every other kind.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "decode_executable",
    level = tracing::Level::INFO,
    skip(section),
    err(Display),
))]
pub fn decode(section: &Section) -> Result<Image> {
    decode_with_contract_header(section, true)
}

/// Read an image emitted by the installed PolyASM compiler and give its
/// function records to an image producer for re-encoding in this format.
#[doc(hidden)]
pub fn decode_compiler_image(section: &Section) -> Result<Image> {
    decode_with_contract_header(section, false)
}

fn decode_with_contract_header(section: &Section, contract_header: bool) -> Result<Image> {
    if section.standardized_kind() != SectionKind::PolytimeExecutable {
        return Err(Error::at_offset(ErrorKind::InvalidSection, 0));
    }
    let mut cursor = Cursor {
        base: 0,
        bytes: section.contents(),
        position: 0,
    };
    if cursor.take(PXE2_MAGIC.len())? != PXE2_MAGIC {
        return Err(cursor.error(ErrorKind::InvalidMagic));
    }
    let function_count = cursor.count(if contract_header {
        FUNCTION_HEADER_BYTES
    } else {
        FUNCTION_HEADER_BYTES - 3
    })?;
    let data_count = cursor.count(DATA_HEADER_BYTES)?;
    let entry = cursor.u32()?;
    let entry = (entry != NO_ENTRY).then_some(entry);
    let mut functions = Vec::with_capacity(function_count);
    for record in 0..function_count {
        functions.push(decode_function(&mut cursor, record, contract_header)?);
    }
    let mut data = Vec::with_capacity(data_count);
    for _ in 0..data_count {
        data.push(decode_data(&mut cursor)?);
    }
    if cursor.remaining() != 0 {
        return Err(cursor.error(ErrorKind::TrailingData));
    }
    let image = Image {
        data,
        entry,
        functions,
    };
    verify(&image)?;
    Ok(image)
}

/// Validates and iterates a relocated PolyASM instruction stream.
pub fn instructions(bytes: &[u8], code_size: u32) -> Result<Instructions<'_>> {
    verify_frames(bytes, code_size)?;
    Ok(Instructions { bytes, position: 0 })
}

fn encode_function(
    writer: &mut Writer,
    function: &Function,
    _record: usize,
) -> Result<()> {
    let name_len = name_len(function.name())?;
    let param_count = u16_len(function.params().len())?;
    let return_count = u16_len(function.returns().len())?;
    let code_len = u32_len(function.code().len())?;
    let relocation_count = u32_len(function.relocations().len())?;
    let start = writer.0.len();
    writer.u16(name_len);
    writer.byte(function.linkage().to_byte());
    writer.byte(u8::from(function.is_defined()));
    writer.byte(function.call_conv().to_byte());
    let [claims, architecture] = function.requested().to_requested_bytes();
    writer.byte(claims);
    writer.byte(architecture);
    match function.approximate_dot() {
        Some(contract) => {
            writer.byte(1);
            writer.byte(contract.gamma_exponent());
            writer.byte(contract.accumulator().to_byte());
        }
        None => {
            writer.byte(0);
            writer.byte(0);
            writer.byte(0);
        }
    }
    writer.u16(param_count);
    writer.u16(return_count);
    writer.u32(function.alignment());
    writer.u32(code_len);
    writer.u32(function.code_size());
    writer.u32(relocation_count);
    writer.u16(function.syscall_id().map_or(NO_SYSCALL_ID, u16::from));
    if writer.0.len().checked_sub(start) != Some(FUNCTION_HEADER_BYTES) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    writer.bytes(function.name().as_bytes());
    for param in function.params().iter().chain(function.returns()) {
        encode_param(writer, *param)?;
    }
    writer.bytes(function.code());
    for relocation in function.relocations() {
        encode_relocation(writer, relocation)?;
    }
    Ok(())
}

fn decode_function(
    cursor: &mut Cursor<'_>,
    _record: usize,
    contract_header: bool,
) -> Result<Function> {
    let name_len = usize::from(cursor.u16()?);
    let linkage = Linkage::from_byte(cursor.byte()?)
        .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
    let defined = match cursor.byte()? {
        0 => false,
        1 => true,
        _ => return Err(cursor.error(ErrorKind::InvalidSection)),
    };
    let call_conv = CallingConvention::from_byte(cursor.byte()?)
        .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
    let claims = cursor.byte()?;
    let architecture = cursor.byte()?;
    let requested = Request::from_requested_bytes([claims, architecture])
        .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
    let (contract_kind, gamma_exponent, accumulator) = if contract_header {
        (cursor.byte()?, cursor.byte()?, cursor.byte()?)
    } else {
        (0, 0, 0)
    };
    let approximate_dot = match (contract_kind, gamma_exponent, accumulator) {
        (0, 0, 0) => None,
        (1, gamma, 0x17) => ApproximateDot::fp32(gamma)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))
            .map(Some)?,
        _ => return Err(cursor.error(ErrorKind::InvalidSection)),
    };
    let param_count = usize::from(cursor.u16()?);
    let return_count = usize::from(cursor.u16()?);
    let alignment = cursor.u32()?;
    let code_len = cursor.len()?;
    let code_size = cursor.u32()?;
    let relocation_count = cursor.count(RELOCATION_HEADER_BYTES)?;
    let syscall_id = cursor.u16()?;
    let name = cursor.string(name_len)?;
    let params = decode_params(cursor, param_count)?;
    let returns = decode_params(cursor, return_count)?;
    let code = cursor.take(code_len)?.to_vec();
    let relocations = decode_relocations(cursor, relocation_count)?;
    let syscall_id = if syscall_id == NO_SYSCALL_ID {
        None
    } else {
        Some(
            u8::try_from(syscall_id)
                .map_err(|_| cursor.error(ErrorKind::InvalidSection))?,
        )
    };
    if defined != syscall_id.is_none() {
        return Err(cursor.error(ErrorKind::InvalidSection));
    }
    Ok(match syscall_id {
        Some(syscall_id) => {
            if linkage != Linkage::Import
                || alignment != 1
                || !code.is_empty()
                || code_size != 0
                || !relocations.is_empty()
                || !requested.is_none()
                || approximate_dot.is_some()
            {
                return Err(cursor.error(ErrorKind::InvalidSection));
            }
            Function {
                alignment: 1,
                approximate_dot,
                call_conv,
                code,
                code_size,
                linkage,
                name,
                params,
                relocations,
                requested,
                returns,
                syscall_id: Some(syscall_id),
            }
        }
        None => Function {
            alignment,
            approximate_dot,
            call_conv,
            code,
            code_size,
            linkage,
            name,
            params,
            relocations,
            requested,
            returns,
            syscall_id: None,
        },
    })
}

fn encode_data(writer: &mut Writer, data: &Data) -> Result<()> {
    let name_len = name_len(&data.name)?;
    let bytes_len = u32_len(data.bytes.len())?;
    let relocation_count = u32_len(data.relocations.len())?;
    let flags = 1 | (u8::from(data.writable) << 1) | (u8::from(data.tls) << 2);
    let start = writer.0.len();
    writer.u16(name_len);
    writer.byte(data.linkage.to_byte());
    writer.byte(flags);
    writer.u32(data.alignment.map_or(NO_ALIGNMENT, u32::from));
    writer.u32(bytes_len);
    writer.u32(relocation_count);
    if writer.0.len().checked_sub(start) != Some(DATA_HEADER_BYTES) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    writer.bytes(data.name.as_bytes());
    writer.bytes(&data.bytes);
    for relocation in &data.relocations {
        encode_relocation(writer, relocation)?;
    }
    Ok(())
}

fn decode_data(cursor: &mut Cursor<'_>) -> Result<Data> {
    let name_len = usize::from(cursor.u16()?);
    let linkage = Linkage::from_byte(cursor.byte()?)
        .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
    let flags = cursor.byte()?;
    if flags & !0b111 != 0 || flags & 1 == 0 {
        return Err(cursor.error(ErrorKind::InvalidSection));
    }
    let alignment = match cursor.u32()? {
        NO_ALIGNMENT => None,
        stated => Some(stated),
    };
    let bytes_len = cursor.len()?;
    let relocation_count = cursor.count(RELOCATION_HEADER_BYTES)?;
    let name = cursor.string(name_len)?;
    let bytes = cursor.take(bytes_len)?.to_vec();
    let relocations = decode_relocations(cursor, relocation_count)?;
    Ok(Data {
        alignment,
        bytes,
        linkage,
        name,
        relocations,
        tls: flags & 4 != 0,
        writable: flags & 2 != 0,
    })
}

fn encode_param(writer: &mut Writer, param: AbiParam) -> Result<()> {
    let start = writer.0.len();
    writer.byte(param.ty.to_byte());
    writer.byte(param.extension.to_byte());
    writer.byte(param.purpose.to_byte());
    writer.byte(0);
    writer.u32(param.struct_size.unwrap_or(NO_STRUCT_SIZE));
    if writer.0.len().checked_sub(start) != Some(ABI_PARAM_BYTES) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(())
}

fn decode_params(
    cursor: &mut Cursor<'_>,
    count: usize,
) -> Result<Vec<AbiParam>> {
    let bytes = count
        .checked_mul(ABI_PARAM_BYTES)
        .ok_or_else(|| cursor.error(ErrorKind::LimitExceeded))?;
    if bytes > cursor.remaining() {
        return Err(cursor.error(ErrorKind::UnexpectedEnd));
    }
    let mut params = Vec::with_capacity(count);
    for _ in 0..count {
        let ty = ScalarType::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidType))?;
        let extension = Extension::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidType))?;
        let purpose = Purpose::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidType))?;
        if cursor.byte()? != 0 {
            return Err(cursor.error(ErrorKind::InvalidType));
        }
        let struct_size = cursor.u32()?;
        params.push(AbiParam {
            extension,
            purpose,
            struct_size: (struct_size != NO_STRUCT_SIZE).then_some(struct_size),
            ty,
        });
    }
    Ok(params)
}

fn encode_relocation(
    writer: &mut Writer,
    relocation: &Relocation,
) -> Result<()> {
    let name_len = name_len(&relocation.name)?;
    let start = writer.0.len();
    writer.u32(relocation.offset);
    writer.u32(relocation.place_offset);
    writer.byte(relocation.kind.to_byte());
    writer.byte(relocation.target.to_byte());
    writer.u16(name_len);
    writer.i64(relocation.addend);
    writer.u32(relocation.target_offset);
    writer.u32(relocation.target_index);
    if writer.0.len().checked_sub(start) != Some(RELOCATION_HEADER_BYTES) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    writer.bytes(relocation.name.as_bytes());
    Ok(())
}

fn decode_relocations(
    cursor: &mut Cursor<'_>,
    count: usize,
) -> Result<Vec<Relocation>> {
    let headers = count
        .checked_mul(RELOCATION_HEADER_BYTES)
        .ok_or_else(|| cursor.error(ErrorKind::LimitExceeded))?;
    if headers > cursor.remaining() {
        return Err(cursor.error(ErrorKind::UnexpectedEnd));
    }
    let mut relocations = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = cursor.u32()?;
        let place_offset = cursor.u32()?;
        let kind = RelocationKind::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
        let target = RelocationTarget::from_byte(cursor.byte()?)
            .ok_or_else(|| cursor.error(ErrorKind::InvalidSection))?;
        let name_len = usize::from(cursor.u16()?);
        let addend = cursor.i64()?;
        let target_offset = cursor.u32()?;
        let target_index = cursor.u32()?;
        let name = cursor.string(name_len)?;
        relocations.push(Relocation {
            addend,
            kind,
            name,
            offset,
            place_offset,
            target,
            target_index,
            target_offset,
        });
    }
    Ok(relocations)
}

/// How many operand bytes one row spends, read off its schema's wire map.
///
/// A table of one number per schema stood here. It said `RegisterDisplacement
/// | RegisterU32 => 5` and stopped, so the length of a schema was declared and
/// **which byte is which operand was declared nowhere** — the encoder and the
/// decoder each decided, and a disagreement between them had no judge. The map
/// in [`crate::wire`] states the fields, this is their sum, and the two
/// readings cannot part because there is only one of them now.
#[inline]
fn operand_len(opcode: Opcode, operands: &[u8]) -> Result<usize> {
    crate::wire::extent(opcode.operand_layout(), operands)
}

const fn atomic_index(opcode: Opcode) -> Option<u16> {
    let tag = opcode.tag();
    let first = FIRST_ATOMIC_OPCODE.tag();
    let last = LAST_ATOMIC_OPCODE.tag();
    if tag < first || tag > last {
        None
    } else {
        Some(tag - first)
    }
}

/// Answers the pointer width every registered import in this image agrees on.
///
/// A `.poly` states no width of its own, and it needs none: the closed syscall
/// table names which slots carry a guest address, so the scalar an image wrote
/// into those slots is the width it assumes. Two widths exist,
/// so the one that admits every registered import is the image's, and an image
/// whose imports answer differently from one another belongs to no target and
/// is refused here, ahead of the host boundary.
///
/// An image with no registered import agrees vacuously and takes the narrower
/// width, which constrains nothing because no slot reads it.
fn image_pointer_width(image: &Image) -> Option<crate::syscall::PointerWidth> {
    [
        crate::syscall::PointerWidth::Bits32,
        crate::syscall::PointerWidth::Bits64,
    ]
    .into_iter()
    .find(|width| {
        image.functions.iter().all(|function| {
            function.syscall_id.is_none_or(|id| {
                crate::syscall::matches_executable(crate::syscall::Offered {
                    id,
                    params: &function.params,
                    returns: &function.returns,
                    width: *width,
                })
            })
        })
    })
}

fn verify(image: &Image) -> Result<()> {
    if let Some(named) = image.entry {
        let entry = usize::try_from(named)
            .map_err(|_| Error::module(ErrorKind::InvalidEntry))?;
        if image
            .functions
            .get(entry)
            .is_none_or(|function| !function.is_defined())
        {
            return Err(Error::module(ErrorKind::InvalidEntry));
        }
    }
    verify_names(image.functions.iter().map(Function::name))?;
    verify_names(image.data.iter().map(|data| data.name.as_str()))?;
    let width = image_pointer_width(image)
        .ok_or_else(|| Error::module(ErrorKind::InvalidType))?;
    for function in &image.functions {
        verify_alignment(Some(function.alignment))?;
        for param in function.params.iter().chain(&function.returns) {
            verify_param(*param)?;
        }
        match function.syscall_id {
            None if function.linkage == Linkage::Import => {
                return Err(Error::module(ErrorKind::InvalidSection));
            }
            None => {
                verify_frames(&function.code, function.code_size)?;
                verify_relocations(
                    &function.code,
                    function.code_size,
                    &function.relocations,
                    image,
                    false,
                )?;
            }
            Some(id) => {
                if function.linkage != Linkage::Import
                    || !function.requested.is_none()
                    || function.approximate_dot.is_some()
                    || !function.code.is_empty()
                    || function.code_size != 0
                    || !function.relocations.is_empty()
                {
                    return Err(Error::module(ErrorKind::InvalidSection));
                }
                if !crate::syscall::matches_executable(
                    crate::syscall::Offered {
                        id,
                        params: &function.params,
                        returns: &function.returns,
                        width,
                    },
                ) {
                    return Err(Error::module(ErrorKind::InvalidType));
                }
            }
        }
    }
    for data in &image.data {
        verify_alignment(data.alignment)?;
        if data.linkage == Linkage::Import {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        verify_relocations(
            &data.bytes,
            u32_len(data.bytes.len())?,
            &data.relocations,
            image,
            true,
        )?;
    }
    Ok(())
}

#[inline]
fn direct_call_opcode(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::Call | Opcode::Call1 | Opcode::Call2 | Opcode::Call3 | Opcode::Call4
    )
}

fn verify_frames(bytes: &[u8], code_size: u32) -> Result<()> {
    let mut position = 0;
    let mut virtual_size = 0_u32;
    while position < bytes.len() {
        let operands_start = position
            .checked_add(FRAME_HEADER_BYTES)
            .ok_or_else(|| Error::module(ErrorKind::UnexpectedEnd))?;
        let header: [u8; FRAME_HEADER_BYTES] = bytes
            .get(position..operands_start)
            .and_then(|header| {
                <[u8; FRAME_HEADER_BYTES]>::try_from(header).ok()
            })
            .ok_or_else(|| Error::module(ErrorKind::UnexpectedEnd))?;
        let [
            tag_low,
            tag_high,
            length_low,
            length_high,
            advance_low,
            advance_high,
            offset_low,
            offset_high,
            request_property,
            request_architecture,
        ] = header;
        let opcode = Opcode::from_tag(u16::from_le_bytes([tag_low, tag_high]))
            .ok_or_else(|| Error::module(ErrorKind::InvalidSection))?;
        let operands_len =
            usize::from(u16::from_le_bytes([length_low, length_high]));
        let advance = u16::from_le_bytes([advance_low, advance_high]);
        let operand_offset = u16::from_le_bytes([offset_low, offset_high]);
        let requested = Request::from_requested_bytes([
            request_property,
            request_architecture,
        ]).ok_or_else(|| Error::module(ErrorKind::InvalidSection))?;
        if !requested.is_none() && !direct_call_opcode(opcode) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let end = operands_start
            .checked_add(operands_len)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| Error::module(ErrorKind::UnexpectedEnd))?;
        let operands = bytes
            .get(operands_start..end)
            .ok_or_else(|| Error::module(ErrorKind::UnexpectedEnd))?;
        if operand_len(opcode, operands)? != operands_len
            || advance == 0
            || usize::from(operand_offset).checked_add(operands_len)
                != Some(usize::from(advance))
        {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        virtual_size = virtual_size
            .checked_add(u32::from(advance))
            .ok_or_else(|| Error::module(ErrorKind::LimitExceeded))?;
        position = end;
    }
    if position != bytes.len() || virtual_size != code_size {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(())
}

fn verify_relocations(
    bytes: &[u8],
    virtual_size: u32,
    relocations: &[Relocation],
    image: &Image,
    data: bool,
) -> Result<()> {
    let mut previous_end = 0;
    for relocation in relocations {
        if relocation.name.as_bytes().contains(&0) {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let width = match (data, relocation.kind) {
            (_, RelocationKind::Absolute32 | RelocationKind::PcRelative32) => 4,
            (false, RelocationKind::Absolute64) => 4,
            (true, RelocationKind::Absolute64) => 8,
            (_, RelocationKind::HostCall8) => 1,
        };
        let offset = usize::try_from(relocation.offset)
            .map_err(|_| Error::module(ErrorKind::InvalidSection))?;
        let end = offset
            .checked_add(width)
            .filter(|end| offset >= previous_end && *end <= bytes.len())
            .ok_or_else(|| Error::module(ErrorKind::InvalidSection))?;
        previous_end = end;
        if relocation.place_offset >= virtual_size && virtual_size != 0 {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        let valid_target = match relocation.target {
            RelocationTarget::Function => {
                usize::try_from(relocation.target_index)
                    .ok()
                    .and_then(|index| image.functions.get(index))
                    .is_some_and(|target| {
                        target.is_defined()
                            && relocation.target_offset <= target.code_size
                    })
            }
            RelocationTarget::Data => usize::try_from(relocation.target_index)
                .ok()
                .and_then(|index| image.data.get(index))
                .is_some_and(|target| {
                    usize::try_from(relocation.target_offset)
                        .is_ok_and(|end| end <= target.bytes.len())
                }),
            RelocationTarget::Syscall => {
                relocation.kind == RelocationKind::HostCall8
                    && relocation.target_offset == 0
                    && u8::try_from(relocation.target_index)
                        .ok()
                        .and_then(crate::syscall::by_id)
                        .is_some()
            }
            RelocationTarget::FunctionOffset => {
                relocation.target_index == NO_TARGET_INDEX
                    && relocation.target_offset <= virtual_size
            }
        };
        if !valid_target {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
    }
    Ok(())
}

/// Accepts an alignment an object can be asking for, and refuses the rest.
///
/// An absent alignment is one no object asked for, so there is nothing to
/// verify. A stated one is a modulus, and a modulus that is not a power of two
/// is a placement rule no placement can satisfy.
fn verify_alignment(alignment: Option<u32>) -> Result<()> {
    let Some(alignment) = alignment else {
        return Ok(());
    };
    if !alignment.is_power_of_two() {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    Ok(())
}

fn verify_param(param: AbiParam) -> Result<()> {
    let struct_size = match param.purpose {
        Purpose::StructArgument => param.struct_size.is_some(),
        Purpose::Normal | Purpose::StructReturn | Purpose::VmContext => {
            param.struct_size.is_none()
        }
    };
    if !struct_size
        || (!matches!(param.ty, ScalarType::I8 | ScalarType::I16)
            && param.extension != Extension::None)
    {
        return Err(Error::module(ErrorKind::InvalidType));
    }
    Ok(())
}

fn verify_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut previous = None;
    for name in names {
        if name.is_empty()
            || name.as_bytes().contains(&0)
            || previous.is_some_and(|previous| previous >= name)
        {
            return Err(Error::module(ErrorKind::InvalidSection));
        }
        previous = Some(name);
    }
    Ok(())
}

/// Answers a name's length in the field that precedes it.
///
/// A name is bounded by the `u16` before it, so the conversion is the whole
/// bound and one number states it. The interior NUL is a separate refusal: a
/// name is delimited by its length here and by a terminator wherever a loader
/// hands it on, so a NUL inside one would name two different symbols in the
/// two readings.
fn name_len(name: &str) -> Result<u16> {
    if name.as_bytes().contains(&0) {
        return Err(Error::module(ErrorKind::InvalidSection));
    }
    u16::try_from(name.len())
        .map_err(|_| Error::module(ErrorKind::LimitExceeded))
}

fn u16_len(len: usize) -> Result<u16> {
    u16::try_from(len).map_err(|_| Error::module(ErrorKind::LimitExceeded))
}

fn u32_len(len: usize) -> Result<u32> {
    u32::try_from(len).map_err(|_| Error::module(ErrorKind::LimitExceeded))
}

little_endian_writer! {
    #[derive(Debug, Default)]
    struct Writer { byte, i64, u16, u32 }
}

little_endian_cursor! {
    #[derive(Copy, Clone, Debug)]
    struct Cursor { byte, count, i64, len, string, u16, u32 }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn image() -> Image {
        let stream = InstructionStream::try_encoded(&[
            InstructionRecord {
                advance: 3,
                opcode: Opcode::Xconst8,
                operand_offset: 1,
                operands: vec![0, 42],
            },
            InstructionRecord {
                advance: 1,
                opcode: Opcode::Ret,
                operand_offset: 1,
                operands: vec![],
            },
        ])
        .unwrap();
        let mut image = Image::empty(Some(0));
        image.push_function(Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: String::from("entry"),
            params: Vec::new(),
            relocations: Vec::new(),
            returns: vec![AbiParam::normal(ScalarType::I32)],
            stream,
        }));
        image
    }

    #[test]
    fn codec_owns_named_instructions_and_section_identity() {
        let source = image();
        let section = encode(&source).unwrap();
        assert_eq!(
            section.standardized_kind(),
            SectionKind::PolytimeExecutable
        );
        let decoded = decode(&section).unwrap();
        assert_eq!(decoded, source);
        assert_eq!(
            decoded.functions()[0]
                .instructions()
                .map(Instruction::opcode)
                .collect::<Vec<_>>(),
            [Opcode::Xconst8, Opcode::Ret],
        );
    }

    /// One encoded frame is the bytes [`FRAME_HEADER_BYTES`] names.
    ///
    /// The constant and the encoder are two statements of one layout and the
    /// doc beside the constant is a third. That doc named four `u16` fields
    /// where the encoder writes five, so it and the number it stated
    /// disagreed by two bytes, and nothing computed either. This reads the
    /// operand start the encoder recorded, which is the distance from the
    /// frame to its first operand byte, and holds it to the constant.
    #[test]
    fn one_frame_is_the_bytes_this_constant_names() {
        let stream = InstructionStream::try_encoded(&[InstructionRecord {
            advance: 3,
            opcode: Opcode::Xconst8,
            operand_offset: 1,
            operands: vec![0, 42],
        }])
        .unwrap();
        assert_eq!(
            stream.operand_starts.first().copied(),
            u32::try_from(FRAME_HEADER_BYTES).ok(),
            "the encoder puts an instruction's first operand somewhere other \
             than where FRAME_HEADER_BYTES says the frame ends",
        );
    }

    #[test]
    fn fixed_copy_frames_round_trip_their_tags_and_operands() {
        let stream = InstructionStream::try_encoded(&[
            InstructionRecord {
                advance: 3,
                opcode: Opcode::MemoryCopy8,
                operand_offset: 1,
                operands: vec![3, 7],
            },
            InstructionRecord {
                advance: 3,
                opcode: Opcode::MemoryCopy64,
                operand_offset: 1,
                operands: vec![7, 3],
            },
        ])
        .unwrap();
        let decoded = instructions(stream.bytes(), stream.code_size())
            .unwrap()
            .collect::<Vec<_>>();

        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].opcode(), Opcode::MemoryCopy8);
        assert_eq!(decoded[0].operands(), [3, 7]);
        assert_eq!(decoded[1].opcode(), Opcode::MemoryCopy64);
        assert_eq!(decoded[1].operands(), [7, 3]);
    }

    /// The positive canary: every scalar the registry spells that names one
    /// register cuts a value to its own width, and the cut is the width's own
    /// mask rather than a number written here.
    ///
    /// The denominator is the registry's own count of scalars, so a tenth
    /// spelling added to [`ScalarType`] arrives here unanswered rather than
    /// falling into a wildcard that would grant it a width.
    #[test]
    fn every_register_wide_scalar_cuts_a_value_to_its_own_width() {
        let named = [
            (ScalarType::I8, 8_u32),
            (ScalarType::I16, 16),
            (ScalarType::F16, 16),
            (ScalarType::I32, 32),
            (ScalarType::F32, 32),
            (ScalarType::I64, 64),
            (ScalarType::F64, 64),
        ];
        assert_eq!(named.len(), 7, "the register-wide scalars are seven");
        for (ty, bits) in named {
            assert_eq!(ty.bits(), bits, "{ty:?} states the wrong width");
            assert_eq!(
                ty.narrowed(u64::MAX),
                Some(u64::MAX >> (u64::BITS - bits)),
                "{ty:?} does not cut to its own width",
            );
            assert_eq!(
                ty.narrowed(0),
                Some(0),
                "{ty:?} does not leave zero alone",
            );
        }
    }

    /// The negative canary: the two spellings that name no single register
    /// answer the absence and never a value.
    ///
    /// Their width still answers, because how wide a value is and whether it
    /// fits one register are two questions and only the second is refused.
    #[test]
    fn the_two_scalars_wider_than_a_register_cut_nothing() {
        let named = [ScalarType::I128, ScalarType::F128];
        assert_eq!(named.len(), 2, "the wider-than-register scalars are two");
        for ty in named {
            assert_eq!(ty.bits(), 128, "{ty:?} states the wrong width");
            assert_eq!(
                ty.narrowed(u64::MAX),
                None,
                "{ty:?} cut a value it names no register for",
            );
        }
    }

    /// One body of the shape a guest marks, under whatever name is asked
    /// for.
    ///
    /// Two records are built from this so the second one's header has to be
    /// found by walking the first, which is the walk a reader of a real
    /// container performs and the one a fixed stride would hide.
    fn body(name: &str) -> Function {
        let stream = InstructionStream::try_encoded(&[InstructionRecord {
            advance: 1,
            opcode: Opcode::Ret,
            operand_offset: 1,
            operands: vec![],
        }])
        .unwrap();
        Function::defined(DefinedFunction {
            alignment: 1,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: String::from(name),
            params: Vec::new(),
            relocations: Vec::new(),
            returns: Vec::new(),
            stream,
        })
    }

    /// Answers where one record's header begins, by walking the records
    /// before it exactly as the format says they are laid out.
    ///
    /// Written here rather than taken from the encoder, because a test that
    /// asked the encoder where it put the bytes would agree with the encoder
    /// whatever the encoder did. Every stride in it is one the constants
    /// above name.
    fn record_offset(section: &Section, ordinal: usize) -> usize {
        let bytes = section.contents();
        let mut at = HEADER_BYTES;
        for _ in 0..ordinal {
            let name_len =
                usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
            let params =
                usize::from(u16::from_le_bytes([bytes[at + 10], bytes[at + 11]]));
            let returns = usize::from(u16::from_le_bytes([
                bytes[at + 12],
                bytes[at + 13],
            ]));
            let code_len = u32::from_le_bytes([
                bytes[at + 18],
                bytes[at + 19],
                bytes[at + 20],
                bytes[at + 21],
            ]) as usize;
            let relocations = u32::from_le_bytes([
                bytes[at + 26],
                bytes[at + 27],
                bytes[at + 28],
                bytes[at + 29],
            ]) as usize;
            assert_eq!(relocations, 0, "this fixture relocates nothing");
            at += FUNCTION_HEADER_BYTES
                + name_len
                + (params + returns) * ABI_PARAM_BYTES
                + code_len;
        }
        at
    }

    /// The request is the bytes at offsets 5 and 6 of a function record, the
    /// claims then the architecture, and it carries what the guest named.
    ///
    /// The whole of the encoding this crate states, checked as bytes at
    /// offsets this test computes from the format's own constants rather than
    /// from the encoder. `0x01` is `ACCELERATOR`, the one bit
    /// `offload::<Accelerator, ..>` sets, and `0x08` is the `Npu` row, the
    /// eighth architecture the request table names.
    #[test]
    fn a_requested_record_spells_its_property_then_its_architecture() {
        let mut image = Image::empty(Some(0));
        image.push_function(body("marked"));
        assert!(image.request_offload(
            "marked",
            Request::onto(Attributes::ACCELERATOR, Architecture::Npu),
        ));
        let section = encode(&image).unwrap();
        let at = record_offset(&section, 0);

        assert_eq!(at, HEADER_BYTES, "the first record follows the header");
        assert_eq!(
            section.contents()[at + 5],
            0x01,
            "the claims byte does not spell ACCELERATOR",
        );
        assert_eq!(
            section.contents()[at + 6],
            0x08,
            "the architecture byte does not spell the Npu row",
        );
    }

    /// A record nobody marked spells no request, in both bytes.
    ///
    /// The control the test above needs: two zero bytes at the same two
    /// offsets, so a reader cannot mistake "asked for nothing" for "asked for
    /// the first row of each table".
    #[test]
    fn an_unmarked_record_spells_no_request_in_either_byte() {
        let mut image = Image::empty(Some(0));
        image.push_function(body("plain"));
        let section = encode(&image).unwrap();
        let at = record_offset(&section, 0);

        assert_eq!(section.contents()[at + 5], 0x00, "a claim was invented");
        assert_eq!(
            section.contents()[at + 6],
            0x00,
            "a target was invented for a record that named none",
        );
        assert_eq!(decode(&section).unwrap().functions()[0].requested(), {
            Request::NONE
        });
    }

    /// Two marked records carry two different requests, each on its own
    /// record.
    ///
    /// The ordinal is what is under test as much as the bytes: a writer that
    /// put both requests on the first record, or one that put the second
    /// record's request at a stride from the first, fails here. The second
    /// record's header is found by walking the first, at a name length
    /// deliberately different from it.
    #[test]
    fn two_marked_records_carry_two_requests_on_the_right_records() {
        let mut image = Image::empty(Some(0));
        image.push_function(body("first"));
        image.push_function(body("second_body"));
        assert!(image.request_offload(
            "first",
            Request::onto(Attributes::ACCELERATOR, Architecture::Npu),
        ));
        assert!(image.request_offload(
            "second_body",
            Request::onto(Attributes::STATIC_MEMORY, Architecture::Gpu),
        ));
        let section = encode(&image).unwrap();
        let first = record_offset(&section, 0);
        let second = record_offset(&section, 1);

        assert_eq!(
            (section.contents()[first + 5], section.contents()[first + 6]),
            (0x01, 0x08),
            "the first record does not carry ACCELERATOR onto Npu",
        );
        assert_eq!(
            (
                section.contents()[second + 5],
                section.contents()[second + 6]
            ),
            (0x20, 0x06),
            "the second record does not carry STATIC_MEMORY onto Gpu",
        );

        let decoded = decode(&section).unwrap();
        assert_eq!(
            decoded.functions()[0].requested(),
            Request::onto(Attributes::ACCELERATOR, Architecture::Npu),
        );
        assert_eq!(
            decoded.functions()[1].requested(),
            Request::onto(Attributes::STATIC_MEMORY, Architecture::Gpu),
        );
    }

    /// Every request the format declares survives one encode and one decode.
    ///
    /// Every claim set against every architecture row and against no row at
    /// all, so a codec that dropped one half, swapped the two bytes or
    /// widened one of them is caught by the pair it lost.
    #[test]
    fn every_declared_request_arrives_whole() {
        let mut targets = vec![None];
        targets.extend(Architecture::DECLARED.iter().copied().map(Some));
        for bits in 0..=Attributes::DECLARED.bits() {
            let property = Attributes::from_bits_truncate(bits);
            for target in &targets {
                let requested = match target {
                    None => Request::claiming(property),
                    Some(architecture) => {
                        Request::onto(property, *architecture)
                    }
                };
                let mut image = Image::empty(Some(0));
                image.push_function(body("marked"));
                assert!(image.request_offload("marked", requested));
                let section = encode(&image).unwrap();
                let at = record_offset(&section, 0);
                let carried =
                    [section.contents()[at + 5], section.contents()[at + 6]];

                assert_eq!(
                    carried,
                    requested.to_requested_bytes(),
                    "{requested:?} was not written as the bytes it spells",
                );
                assert_eq!(
                    decode(&section).unwrap().functions()[0].requested(),
                    requested,
                    "{requested:?} did not survive a decode",
                );
            }
        }
    }

    /// A host import carrying a request is refused at both ends.
    ///
    /// An import names a host operation and has no body, so a request on it
    /// asks for something that is already the host's to be moved onto a
    /// device. `encode` refused it before this and the decoder did not, which
    /// made the two ends of one codec disagree about what a valid record is:
    /// a file nothing in this tree can write was a file this tree would read.
    ///
    /// The damage is written at the offsets the format states the two bytes
    /// are at, so a decoder that stopped reading either of them passes
    /// nothing here.
    #[test]
    fn a_host_import_carrying_a_request_is_refused_at_both_ends() {
        let width = crate::syscall::PointerWidth::Bits32;
        let descriptor =
            crate::syscall::by_id(crate::syscall::Id::PipeClose.to_byte())
                .expect("a registered host operation");
        let mut image = Image::empty(Some(0));
        image.push_function(body("caller"));
        image.push_function(Function::syscall(SyscallFunction {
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
        let clean = encode(&image).expect("an unrequested import encodes");
        let name = String::from(descriptor.name());
        let at = record_offset(&clean, 1);

        assert!(image.request_offload(
            &name,
            Request::onto(Attributes::ACCELERATOR, Architecture::Npu),
        ));
        assert!(
            encode(&image).is_err(),
            "an import carrying a request was written into an image",
        );

        for (offset, byte) in [(at + 5, 0x01_u8), (at + 6, 0x08)] {
            let mut contents = clean.contents().to_vec();
            contents[offset] = byte;
            let forged = Section::standardized(
                SectionKind::PolytimeExecutable,
                contents,
            );
            assert!(
                decode(&forged).is_err(),
                "an import requesting {byte:#04x} at {offset} decoded anyway",
            );
        }
        assert!(
            decode(&clean).is_ok(),
            "the unrequested import stopped decoding",
        );
    }

    /// A byte naming no architecture stops at the decoder.
    ///
    /// The refusal the request table documents: a target this build does not
    /// name, kept, is a value nothing can act on, and read, is authority
    /// granted to something nothing checks. The damage is written at the
    /// offset the format states the byte is at, so a decoder that read some
    /// other byte passes nothing here.
    #[test]
    fn an_architecture_this_build_does_not_name_is_refused() {
        let mut image = Image::empty(Some(0));
        image.push_function(body("marked"));
        assert!(image.request_offload(
            "marked",
            Request::onto(Attributes::ACCELERATOR, Architecture::Npu),
        ));
        let section = encode(&image).unwrap();
        let at = record_offset(&section, 0);

        for row in [0x11_u8, 0x80, 0xff] {
            let mut contents = section.contents().to_vec();
            contents[at + 6] = row;
            let damaged = Section::standardized(
                SectionKind::PolytimeExecutable,
                contents,
            );
            assert!(
                decode(&damaged).is_err(),
                "row {row:#04x} names no architecture and decoded anyway",
            );
        }
    }

    #[test]
    fn decoder_rejects_magic_and_instruction_tag_damage() {
        let section = encode(&image()).unwrap();
        for offset in [
            0_usize,
            3,
            HEADER_BYTES + FUNCTION_HEADER_BYTES + "entry".len(),
        ] {
            let mut contents = section.contents().to_vec();
            contents[offset] ^= 0x80;
            let damaged = Section::standardized(
                SectionKind::PolytimeExecutable,
                contents,
            );
            assert!(decode(&damaged).is_err());
        }
    }
}
