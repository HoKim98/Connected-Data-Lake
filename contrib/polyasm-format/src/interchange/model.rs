//! Canonical interchange ABI and executable image model.

extern crate alloc;

use alloc::{string::String, vec::Vec};

/// The canonical interchange section version.
pub const VERSION: u16 = 1;

/// Sentinel stored by locally defined functions in the syscall-ID field.
pub const NO_SYSCALL_ID: u16 = u16::MAX;

stable_enum! {
    /// Interchange ABI scalar and vector types emitted by Cranelift.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum AbiType: u8 {
        I8 = 1,
        I16 = 2,
        I32 = 3,
        I64 = 4,
        I128 = 5,
        F16 = 6,
        F32 = 7,
        F64 = 8,
        F128 = 9
    }
    from_byte(u8), "Decodes a stable interchange ABI type tag."
}

stable_enum! {
    /// Integer extension applied at an interchange ABI boundary.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum AbiExtension: u8 {
        None = 0,
        Unsigned = 1,
        Signed = 2
    }
    from_byte(u8), "Decodes a stable interchange ABI extension tag."
}

stable_enum! {
    /// Special purpose of one interchange ABI parameter.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum AbiPurpose: u8 {
        Normal = 0,
        StructArgument = 1,
        StructReturn = 2,
        VmContext = 3
    }
    from_byte(u8), "Decodes a stable interchange ABI purpose tag."
}

stable_enum! {
    /// Linkage retained as audit metadata in a closed executable image.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Linkage: u8 {
        Import = 0,
        Local = 1,
        Hidden = 2,
        Preemptible = 3,
        Export = 4
    }
    from_byte(u8), "Decodes a stable interchange linkage tag."
}

stable_enum! {
    /// Cranelift calling convention retained by an interchange function.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum CallConv: u8 {
        Fast = 0,
        Cold = 1,
        Tail = 2,
        SystemV = 3
    }
    from_byte(u8), "Decodes a stable interchange calling-convention tag."
}

stable_enum! {
    /// A relocation encoding supported by the closed interchange loader.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum RelocationKind: u8 {
        Abs4 = 0,
        Abs8 = 1,
        PcRelative4 = 2,
        HostCallU8 = 3
    }
    from_byte(u8), "Decodes a stable interchange relocation encoding."
}

stable_enum! {
    /// A relocation target namespace.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum RelocationTarget: u8 {
        Function = 0,
        Data = 1,
        Syscall = 2,
        SelfFunctionOffset = 3
    }
    from_byte(u8), "Decodes a closed interchange relocation target namespace."
}

/// One typed parameter or result in an interchange function signature.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AbiParam {
    extension: AbiExtension,
    purpose: AbiPurpose,
    struct_size: u32,
    ty: AbiType,
}

impl AbiParam {
    /// Creates a normal, unextended scalar parameter.
    #[inline]
    pub const fn normal(ty: AbiType) -> Self {
        Self::new(ty, AbiExtension::None, AbiPurpose::Normal, 0)
    }

    /// Creates a fully specified ABI parameter.
    #[inline]
    pub const fn new(
        ty: AbiType,
        extension: AbiExtension,
        purpose: AbiPurpose,
        struct_size: u32,
    ) -> Self {
        Self {
            extension,
            purpose,
            struct_size,
            ty,
        }
    }

    /// Returns the integer extension.
    #[inline]
    pub const fn extension(self) -> AbiExtension {
        self.extension
    }

    /// Returns the ABI purpose.
    #[inline]
    pub const fn purpose(self) -> AbiPurpose {
        self.purpose
    }

    /// Returns the by-value struct-argument size, or zero otherwise.
    #[inline]
    pub const fn struct_size(self) -> u32 {
        self.struct_size
    }

    /// Returns the scalar or vector type.
    #[inline]
    pub const fn ty(self) -> AbiType {
        self.ty
    }
}

/// One relocation in function code or initialized data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relocation {
    addend: i64,
    kind: RelocationKind,
    name: String,
    offset: u32,
    target: RelocationTarget,
    target_index: u32,
    target_offset: u32,
}

impl Relocation {
    /// Creates one relocation. `name` is audit metadata only.
    #[inline]
    pub fn new(
        offset: u32,
        kind: RelocationKind,
        target: RelocationTarget,
        name: impl Into<String>,
        addend: i64,
        target_index: u32,
        target_offset: u32,
    ) -> Self {
        Self {
            addend,
            kind,
            name: name.into(),
            offset,
            target,
            target_index,
            target_offset,
        }
    }

    /// Returns the signed relocation addend.
    #[inline]
    pub const fn addend(&self) -> i64 {
        self.addend
    }

    /// Returns the relocation encoding.
    #[inline]
    pub const fn kind(&self) -> RelocationKind {
        self.kind
    }

    /// Returns target audit metadata. It is never runtime lookup authority.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the offset of the relocation field in its containing bytes.
    #[inline]
    pub const fn offset(&self) -> u32 {
        self.offset
    }

    /// Returns the closed target namespace.
    #[inline]
    pub const fn target(&self) -> RelocationTarget {
        self.target
    }

    /// Returns the execution-authoritative record index or syscall ID.
    #[inline]
    pub const fn target_index(&self) -> u32 {
        self.target_index
    }

    /// Returns the offset inside the selected function or data record.
    #[inline]
    pub const fn target_offset(&self) -> u32 {
        self.target_offset
    }
}

/// Test-only mutators that malform one relocation field at a time.
///
/// A fail-closed test must break exactly one invariant, so the owning type
/// declares each permitted mutation instead of publishing its fields. No
/// production build compiles this block.
#[cfg(test)]
impl Relocation {
    pub(crate) fn set_name(&mut self, name: &str) {
        self.name = String::from(name);
    }

    pub(crate) const fn set_offset(&mut self, offset: u32) {
        self.offset = offset;
    }

    pub(crate) const fn set_target(&mut self, target: RelocationTarget) {
        self.target = target;
    }
}

/// One function record in an interchange image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    alignment: u32,
    call_conv: CallConv,
    code: Vec<u8>,
    linkage: Linkage,
    name: String,
    params: Vec<AbiParam>,
    relocations: Vec<Relocation>,
    returns: Vec<AbiParam>,
    syscall_id: Option<u8>,
}

impl Function {
    /// Creates a locally defined function.
    #[allow(clippy::too_many_arguments)]
    pub fn defined(
        name: impl Into<String>,
        linkage: Linkage,
        call_conv: CallConv,
        params: Vec<AbiParam>,
        returns: Vec<AbiParam>,
        alignment: u32,
        code: Vec<u8>,
        relocations: Vec<Relocation>,
    ) -> Self {
        Self {
            alignment,
            call_conv,
            code,
            linkage,
            name: name.into(),
            params,
            relocations,
            returns,
            syscall_id: None,
        }
    }

    /// Rebuilds one function record exactly as a decoder read it.
    ///
    /// A decoder restores every field from the wire rather than re-deriving
    /// any of them, so it cannot borrow the defaulting of [`Self::syscall`]
    /// without losing an encoded alignment. `verify` still rejects a record
    /// whose fields disagree.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decoded(
        name: String,
        linkage: Linkage,
        call_conv: CallConv,
        params: Vec<AbiParam>,
        returns: Vec<AbiParam>,
        alignment: u32,
        code: Vec<u8>,
        relocations: Vec<Relocation>,
        syscall_id: Option<u8>,
    ) -> Self {
        Self {
            alignment,
            call_conv,
            code,
            linkage,
            name,
            params,
            relocations,
            returns,
            syscall_id,
        }
    }

    /// Creates an undefined function bound to a compile-time syscall ID.
    pub fn syscall(
        name: impl Into<String>,
        call_conv: CallConv,
        params: Vec<AbiParam>,
        returns: Vec<AbiParam>,
        syscall_id: u8,
    ) -> Self {
        Self {
            alignment: 1,
            call_conv,
            code: Vec::new(),
            linkage: Linkage::Import,
            name: name.into(),
            params,
            relocations: Vec::new(),
            returns,
            syscall_id: Some(syscall_id),
        }
    }

    /// Returns the required code alignment.
    #[inline]
    pub const fn alignment(&self) -> u32 {
        self.alignment
    }

    /// Returns the Cranelift calling convention.
    #[inline]
    pub const fn call_conv(&self) -> CallConv {
        self.call_conv
    }

    /// Returns the encoded interchange instructions.
    #[inline]
    pub fn code(&self) -> &[u8] {
        &self.code
    }

    /// Returns whether this record contains executable code.
    #[inline]
    pub const fn is_defined(&self) -> bool {
        self.syscall_id.is_none()
    }

    /// Returns retained linkage metadata.
    #[inline]
    pub const fn linkage(&self) -> Linkage {
        self.linkage
    }

    /// Returns the audit name.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns parameter ABI metadata.
    #[inline]
    pub fn params(&self) -> &[AbiParam] {
        &self.params
    }

    /// Returns code relocations.
    #[inline]
    pub fn relocations(&self) -> &[Relocation] {
        &self.relocations
    }

    /// Returns result ABI metadata.
    #[inline]
    pub fn returns(&self) -> &[AbiParam] {
        &self.returns
    }

    /// Returns the compile-time syscall ID for an undefined function.
    #[inline]
    pub const fn syscall_id(&self) -> Option<u8> {
        self.syscall_id
    }
}

/// Test-only mutators that malform one function record at a time.
#[cfg(test)]
impl Function {
    pub(crate) fn push_param(&mut self, param: AbiParam) {
        self.params.push(param);
    }

    pub(crate) fn relocation_mut(&mut self, index: usize) -> &mut Relocation {
        &mut self.relocations[index]
    }

    pub(crate) fn set_code(&mut self, code: Vec<u8>) {
        self.code = code;
    }

    pub(crate) fn set_param(&mut self, index: usize, param: AbiParam) {
        self.params[index] = param;
    }

    pub(crate) fn set_relocations(&mut self, relocations: Vec<Relocation>) {
        self.relocations = relocations;
    }
}

/// One initialized data record in an interchange image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Data {
    alignment: u32,
    bytes: Vec<u8>,
    linkage: Linkage,
    name: String,
    relocations: Vec<Relocation>,
    tls: bool,
    writable: bool,
}

impl Data {
    /// Creates one locally defined data object.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        linkage: Linkage,
        alignment: u32,
        writable: bool,
        tls: bool,
        bytes: Vec<u8>,
        relocations: Vec<Relocation>,
    ) -> Self {
        Self {
            alignment,
            bytes,
            linkage,
            name: name.into(),
            relocations,
            tls,
            writable,
        }
    }

    /// Returns the required data alignment.
    #[inline]
    pub const fn alignment(&self) -> u32 {
        self.alignment
    }

    /// Returns initialized bytes.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns retained linkage metadata.
    #[inline]
    pub const fn linkage(&self) -> Linkage {
        self.linkage
    }

    /// Returns the audit name.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns data relocations.
    #[inline]
    pub fn relocations(&self) -> &[Relocation] {
        &self.relocations
    }

    /// Returns whether this object is thread-local.
    #[inline]
    pub const fn is_tls(&self) -> bool {
        self.tls
    }

    /// Returns whether guest code may mutate this object.
    #[inline]
    pub const fn is_writable(&self) -> bool {
        self.writable
    }
}

/// Test-only mutators that malform one data record at a time.
#[cfg(test)]
impl Data {
    pub(crate) fn relocation_mut(&mut self, index: usize) -> &mut Relocation {
        &mut self.relocations[index]
    }

    pub(crate) fn set_bytes(&mut self, bytes: Vec<u8>) {
        self.bytes = bytes;
    }

    pub(crate) fn set_relocations(&mut self, relocations: Vec<Relocation>) {
        self.relocations = relocations;
    }
}

/// A closed interchange executable image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    data: Vec<Data>,
    entry: u32,
    functions: Vec<Function>,
}

impl Image {
    /// Creates an empty image with a function-record entry index.
    #[inline]
    pub const fn new(entry: u32) -> Self {
        Self {
            data: Vec::new(),
            entry,
            functions: Vec::new(),
        }
    }

    /// Returns all data records.
    #[inline]
    pub fn data(&self) -> &[Data] {
        &self.data
    }

    /// Returns the entry function-record index.
    #[inline]
    pub const fn entry(&self) -> u32 {
        self.entry
    }

    /// Returns all function records in canonical name order.
    #[inline]
    pub fn functions(&self) -> &[Function] {
        &self.functions
    }

    /// Appends a data record.
    #[inline]
    pub fn push_data(&mut self, data: Data) {
        self.data.push(data)
    }

    /// Appends a function record.
    #[inline]
    pub fn push_function(&mut self, function: Function) {
        self.functions.push(function)
    }
}

/// Test-only borrows that reach one record of a malformed image.
#[cfg(test)]
impl Image {
    pub(crate) fn data_mut(&mut self, index: usize) -> &mut Data {
        &mut self.data[index]
    }

    pub(crate) fn function_mut(&mut self, index: usize) -> &mut Function {
        &mut self.functions[index]
    }
}

/// The escape byte that introduces one extended interchange opcode.
pub const EXTENDED_OPCODE_ESCAPE: u8 = 220;

/// The first extended interchange opcode PolyASM claims for its own
/// instructions.
///
/// The upstream interchange fills the extended space through 322 and
/// PolyASM claims no base opcode at all, so a later upstream release cannot
/// collide with one.
pub const ATOMIC_OPCODE_BASE: u16 = 323;

/// The extended interchange opcode of the sequentially consistent fence.
///
/// The fence follows the last atomic access, so PolyASM owns exactly
/// `ATOMIC_OPCODE_BASE..=ATOMIC_FENCE_OPCODE` and nothing else.
pub const ATOMIC_FENCE_OPCODE: u16 =
    ATOMIC_OPCODE_BASE + ATOMIC_OPERATIONS * ATOMIC_SPELLINGS;

/// The number of interchange integer registers one instruction operand may
/// name.
pub const REGISTER_COUNT: u8 = 32;

const ATOMIC_ADDRESS_SIZE: usize = 5;
const ATOMIC_HEADER_SIZE: usize = 3;
const ATOMIC_OPERATIONS: u16 = 14;
const ATOMIC_SPELLINGS: u16 = 7;

const fn atomic_index(opcode: u16) -> Option<u16> {
    if opcode < ATOMIC_OPCODE_BASE || opcode >= ATOMIC_FENCE_OPCODE {
        return None;
    }
    Some(opcode - ATOMIC_OPCODE_BASE)
}

stable_enum! {
    /// An explicit byte order named by one interchange opcode.
    ///
    /// PolyASM publishes no native byte order, so a multi-byte access selects
    /// one of these two portable orders, and the selection is opcode identity
    /// rather than an operand a machine could fill in for itself.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum ByteOrder: u8 {
        Little = 0,
        Big = 1
    }
    from_byte(u8), "Decodes a stable explicit byte-order tag."
}

stable_enum! {
    /// One atomic guest-memory operation.
    ///
    /// The tags are the opcode order: an atomic opcode is derived from this
    /// operation and its spelling, never remembered as a table of numbers.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum AtomicOperation: u8 {
        Load = 0,
        Store = 1,
        CompareAndSwap = 2,
        Add = 3,
        Sub = 4,
        And = 5,
        Nand = 6,
        Or = 7,
        Xor = 8,
        Exchange = 9,
        SignedMin = 10,
        SignedMax = 11,
        UnsignedMin = 12,
        UnsignedMax = 13
    }
    from_byte(u8), "Decodes a stable atomic operation tag."
}

impl AtomicOperation {
    /// Decodes the operation named by one extended interchange opcode.
    #[inline]
    pub const fn from_opcode(opcode: u16) -> Option<Self> {
        match atomic_index(opcode) {
            Some(index) => Self::from_byte((index / ATOMIC_SPELLINGS) as u8),
            None => None,
        }
    }

    /// Returns whether this operation names a destination register.
    ///
    /// Only a store leaves the loaded value unnamed.
    #[inline]
    pub const fn names_destination(self) -> bool {
        !matches!(self, Self::Store)
    }

    /// Returns whether this operation names a source register.
    ///
    /// Only a load observes no previous value.
    #[inline]
    pub const fn names_source(self) -> bool {
        !matches!(self, Self::Load)
    }
}

stable_enum! {
    /// The width and explicit byte order of one atomic guest-memory access.
    ///
    /// One byte has no byte order, so an 8-bit access is a single spelling and
    /// every wider width is a little and a big pair, exactly as the ordinary
    /// load and store spell their own widths.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum AtomicSpelling: u8 {
        I8 = 0,
        I16Little = 1,
        I16Big = 2,
        I32Little = 3,
        I32Big = 4,
        I64Little = 5,
        I64Big = 6
    }
    from_byte(u8), "Decodes a stable atomic width-and-byte-order tag."
}

impl AtomicSpelling {
    /// Decodes the width and byte order named by one extended interchange
    /// opcode.
    #[inline]
    pub const fn from_opcode(opcode: u16) -> Option<Self> {
        match atomic_index(opcode) {
            Some(index) => Self::from_byte((index % ATOMIC_SPELLINGS) as u8),
            None => None,
        }
    }

    /// Returns the explicit byte order, absent only for a one-byte access.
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

    /// Returns the access width in bytes.
    #[inline]
    pub const fn bytes(self) -> usize {
        match self {
            Self::I8 => 1,
            Self::I16Big | Self::I16Little => 2,
            Self::I32Big | Self::I32Little => 4,
            Self::I64Big | Self::I64Little => 8,
        }
    }
}

/// One atomic guest-memory access in an interchange instruction stream.
///
/// The ordinary interchange load and store shape is kept exactly: the value
/// register comes first for a load and last for a store, and the address is
/// one `o32` operand, a base register and a signed 32-bit displacement in five
/// bytes. That operand carries no bound, so an atomic is bounded where an
/// ordinary load and store are, by the executor's guest-memory region check,
/// and alignment belongs to the executor too. A read-modify-write and a
/// compare-and-swap name both registers; a compare-and-swap reads its expected
/// value from the destination register and its replacement from the source
/// register, and leaves the loaded value in the destination.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtomicAccess {
    base: u8,
    destination: u8,
    offset: i32,
    operation: AtomicOperation,
    source: u8,
    spelling: AtomicSpelling,
}

impl AtomicAccess {
    /// Creates an atomic load, which observes no previous value.
    #[inline]
    pub const fn load(
        spelling: AtomicSpelling,
        destination: u8,
        base: u8,
        offset: i32,
    ) -> Self {
        Self::new(
            AtomicOperation::Load,
            spelling,
            destination,
            base,
            offset,
            0,
        )
    }

    /// Creates a fully specified atomic access.
    #[inline]
    pub const fn new(
        operation: AtomicOperation,
        spelling: AtomicSpelling,
        destination: u8,
        base: u8,
        offset: i32,
        source: u8,
    ) -> Self {
        Self {
            base,
            destination,
            offset,
            operation,
            source,
            spelling,
        }
    }

    /// Creates an atomic store, which names no destination register.
    #[inline]
    pub const fn store(
        spelling: AtomicSpelling,
        base: u8,
        offset: i32,
        source: u8,
    ) -> Self {
        Self::new(AtomicOperation::Store, spelling, 0, base, offset, source)
    }

    /// Returns the address base register.
    #[inline]
    pub const fn base(self) -> u8 {
        self.base
    }

    /// Returns the destination register, zero when none is named.
    #[inline]
    pub const fn destination(self) -> u8 {
        self.destination
    }

    /// Returns the signed displacement added to the base register.
    #[inline]
    pub const fn offset(self) -> i32 {
        self.offset
    }

    /// Returns the extended interchange opcode naming this access.
    #[inline]
    pub const fn opcode(self) -> u16 {
        ATOMIC_OPCODE_BASE
            + self.operation as u16 * ATOMIC_SPELLINGS
            + self.spelling as u16
    }

    /// Returns the atomic operation.
    #[inline]
    pub const fn operation(self) -> AtomicOperation {
        self.operation
    }

    /// Returns the source register, zero when none is named.
    #[inline]
    pub const fn source(self) -> u8 {
        self.source
    }

    /// Returns the access width and its explicit byte order.
    #[inline]
    pub const fn spelling(self) -> AtomicSpelling {
        self.spelling
    }
}

const _: () = assert!(
    AtomicAccess::load(AtomicSpelling::I8, 0, 0, 0).opcode()
        == ATOMIC_OPCODE_BASE
);
const _: () = assert!(
    AtomicAccess::new(
        AtomicOperation::UnsignedMax,
        AtomicSpelling::I64Big,
        0,
        0,
        0,
        0,
    )
    .opcode()
        == ATOMIC_FENCE_OPCODE - 1
);

/// One PolyASM atomic instruction in an interchange instruction stream.
///
/// The upstream interchange names no atomic and no fence, so PolyASM defines
/// its own in the free extended opcode space. Every one is the extended escape
/// byte, the extended opcode as a little-endian `u16`, then the operands.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AtomicInstruction {
    /// A sequentially consistent guest-memory access.
    Access(AtomicAccess),
    /// A sequentially consistent fence, which names no memory and no order.
    Fence,
}

impl AtomicInstruction {
    /// Returns the encoded byte length of this instruction.
    #[inline]
    pub const fn encoded_len(self) -> usize {
        match self {
            Self::Access(access) => {
                ATOMIC_HEADER_SIZE
                    + ATOMIC_ADDRESS_SIZE
                    + access.operation.names_destination() as usize
                    + access.operation.names_source() as usize
            }
            Self::Fence => ATOMIC_HEADER_SIZE,
        }
    }

    /// Returns the extended interchange opcode naming this instruction.
    #[inline]
    pub const fn opcode(self) -> u16 {
        match self {
            Self::Access(access) => access.opcode(),
            Self::Fence => ATOMIC_FENCE_OPCODE,
        }
    }
}
