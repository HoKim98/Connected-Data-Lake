//! Canonical Pulley32 ABI and executable image model.

extern crate alloc;

use alloc::{string::String, vec::Vec};

/// The canonical Pulley32 section version.
pub const VERSION: u16 = 1;

/// Sentinel stored by locally defined functions in the syscall-ID field.
pub const NO_SYSCALL_ID: u16 = u16::MAX;

stable_enum! {
    /// Pulley ABI scalar and vector types emitted by Cranelift.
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
    from_byte(u8), "Decodes a stable Pulley ABI type tag."
}

stable_enum! {
    /// Integer extension applied at a Pulley ABI boundary.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum AbiExtension: u8 {
        None = 0,
        Unsigned = 1,
        Signed = 2
    }
    from_byte(u8), "Decodes a stable Pulley ABI extension tag."
}

stable_enum! {
    /// Special purpose of one Pulley ABI parameter.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum AbiPurpose: u8 {
        Normal = 0,
        StructArgument = 1,
        StructReturn = 2,
        VmContext = 3
    }
    from_byte(u8), "Decodes a stable Pulley ABI purpose tag."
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
    from_byte(u8), "Decodes a stable Pulley linkage tag."
}

stable_enum! {
    /// Cranelift calling convention retained by a Pulley function.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum CallConv: u8 {
        Fast = 0,
        Cold = 1,
        Tail = 2,
        SystemV = 3
    }
    from_byte(u8), "Decodes a stable Pulley calling-convention tag."
}

stable_enum! {
    /// A relocation encoding supported by the closed Pulley32 loader.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum RelocationKind: u8 {
        Abs4 = 0,
        Abs8 = 1,
        PcRelative4 = 2,
        HostCallU8 = 3
    }
    from_byte(u8), "Decodes a stable Pulley relocation encoding."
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
    from_byte(u8), "Decodes a closed Pulley relocation target namespace."
}

/// One typed parameter or result in a Pulley function signature.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AbiParam {
    pub(super) extension: AbiExtension,
    pub(super) purpose: AbiPurpose,
    pub(super) struct_size: u32,
    pub(super) ty: AbiType,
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
    pub(super) addend: i64,
    pub(super) kind: RelocationKind,
    pub(super) name: String,
    pub(super) offset: u32,
    pub(super) target: RelocationTarget,
    pub(super) target_index: u32,
    pub(super) target_offset: u32,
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

/// One function record in a Pulley32 image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub(super) alignment: u32,
    pub(super) call_conv: CallConv,
    pub(super) code: Vec<u8>,
    pub(super) linkage: Linkage,
    pub(super) name: String,
    pub(super) params: Vec<AbiParam>,
    pub(super) relocations: Vec<Relocation>,
    pub(super) returns: Vec<AbiParam>,
    pub(super) syscall_id: Option<u8>,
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

    /// Returns the encoded Pulley instructions.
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

/// One initialized data record in a Pulley32 image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Data {
    pub(super) alignment: u32,
    pub(super) bytes: Vec<u8>,
    pub(super) linkage: Linkage,
    pub(super) name: String,
    pub(super) relocations: Vec<Relocation>,
    pub(super) tls: bool,
    pub(super) writable: bool,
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

/// A closed Pulley32 executable image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub(super) data: Vec<Data>,
    pub(super) entry: u32,
    pub(super) functions: Vec<Function>,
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
