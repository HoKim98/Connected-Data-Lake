//! The compiler's relocatable PolyASM object, `POBJ`.
//!
//! `POBJ` stands beside the public, closed `.poly` executable as its
//! relocatable counterpart. It keeps symbolic interchange relocations, the
//! relocatable semantic graph and the work lifecycle inside ordinary Rust
//! rlibs, and the final link alone translates their names into dense
//! execution indexes.
//!
//! The Rust compiler writes one object per crate and one per allocator shim
//! through [`Object::encode`]; `polytime-frontend-cranelift` reads every
//! object of a crate graph back through [`Object::decode`] and links them.
//! The two sides share this one model, so the object format has one
//! statement.

pub mod callable;
mod codec;
pub mod domain;
pub mod merge;
pub mod vocabulary;
pub mod work;

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use polyasm_format::{
    executable::{
        AbiParam, CallingConvention, Linkage, Opcode, RelocationKind,
    },
    ir::Request,
};

pub use self::callable::{CallableKind, FunctionSignature};
pub use crate::consts::object::MAGIC;

/// What one symbolic relocation of an interchange record names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelocationTarget {
    /// A data object, by symbol.
    Data(String),
    /// A function, by symbol.
    Function(String),
    /// The dedicated memory comparison.
    MemoryCompare,
    /// The dedicated memory copy.
    MemoryCopy,
    /// The dedicated eight-byte memory copy.
    MemoryCopy8,
    /// The dedicated sixty-four-byte memory copy.
    MemoryCopy64,
    /// The dedicated memory move.
    MemoryMove,
    /// The dedicated memory fill.
    MemorySet,
    /// One packet data byte at a fixed displacement.
    PacketDataLoad8Abs { displacement: i32 },
    /// One packet data byte at a register offset.
    PacketDataLoad8Ind,
    /// One big-endian packet data half-word at a fixed displacement.
    PacketDataLoad16BeAbs { displacement: i32 },
    /// One big-endian packet data half-word at a register offset.
    PacketDataLoad16BeInd,
    /// One big-endian packet data word at a fixed displacement.
    PacketDataLoad32BeAbs { displacement: i32 },
    /// One big-endian packet data word at a register offset.
    PacketDataLoad32BeInd,
    /// One link-layer packet byte at a fixed displacement.
    PacketMacLoad8Abs { displacement: i32 },
    /// One link-layer packet byte at a register offset.
    PacketMacLoad8Ind,
    /// One big-endian link-layer half-word at a fixed displacement.
    PacketMacLoad16BeAbs { displacement: i32 },
    /// One big-endian link-layer half-word at a register offset.
    PacketMacLoad16BeInd,
    /// One big-endian link-layer word at a fixed displacement.
    PacketMacLoad32BeAbs { displacement: i32 },
    /// One big-endian link-layer word at a register offset.
    PacketMacLoad32BeInd,
    /// One network-layer packet byte at a fixed displacement.
    PacketNetworkLoad8Abs { displacement: i32 },
    /// One network-layer packet byte at a register offset.
    PacketNetworkLoad8Ind,
    /// One big-endian network-layer half-word at a fixed displacement.
    PacketNetworkLoad16BeAbs { displacement: i32 },
    /// One big-endian network-layer half-word at a register offset.
    PacketNetworkLoad16BeInd,
    /// One big-endian network-layer word at a fixed displacement.
    PacketNetworkLoad32BeAbs { displacement: i32 },
    /// One big-endian network-layer word at a register offset.
    PacketNetworkLoad32BeInd,
    /// The start of the current packet data window.
    PacketDataStart,
    /// The end of the current packet data window.
    PacketDataEnd,
    /// The readable-prefix predicate over a constant length.
    PacketDataRange { length: u32 },
    /// An offset into the record that holds the relocation.
    SelfFunctionOffset(u32),
    /// A compiler-internal name that the final link stops on.
    Unresolved(String),
}

impl RelocationTarget {
    /// Answers the packet row one packet target names and the bits of the
    /// constant it carries, and `None` for a target of another kind.
    ///
    /// The constant is an absolute load's displacement or a range's length;
    /// an indexed load and a window boundary carry zero constants.
    #[must_use]
    pub const fn packet(&self) -> Option<(Opcode, Option<u32>)> {
        Some(match *self {
            Self::PacketDataLoad8Abs { displacement } => (
                Opcode::PacketDataLoad8Abs,
                Some(displacement.cast_unsigned()),
            ),
            Self::PacketDataLoad8Ind => (Opcode::PacketDataLoad8Ind, None),
            Self::PacketDataLoad16BeAbs { displacement } => (
                Opcode::PacketDataLoad16BeAbs,
                Some(displacement.cast_unsigned()),
            ),
            Self::PacketDataLoad16BeInd => {
                (Opcode::PacketDataLoad16BeInd, None)
            }
            Self::PacketDataLoad32BeAbs { displacement } => (
                Opcode::PacketDataLoad32BeAbs,
                Some(displacement.cast_unsigned()),
            ),
            Self::PacketDataLoad32BeInd => {
                (Opcode::PacketDataLoad32BeInd, None)
            }
            Self::PacketMacLoad8Abs { displacement } => (
                Opcode::PacketMacLoad8Abs,
                Some(displacement.cast_unsigned()),
            ),
            Self::PacketMacLoad8Ind => (Opcode::PacketMacLoad8Ind, None),
            Self::PacketMacLoad16BeAbs { displacement } => (
                Opcode::PacketMacLoad16BeAbs,
                Some(displacement.cast_unsigned()),
            ),
            Self::PacketMacLoad16BeInd => (Opcode::PacketMacLoad16BeInd, None),
            Self::PacketMacLoad32BeAbs { displacement } => (
                Opcode::PacketMacLoad32BeAbs,
                Some(displacement.cast_unsigned()),
            ),
            Self::PacketMacLoad32BeInd => (Opcode::PacketMacLoad32BeInd, None),
            Self::PacketNetworkLoad8Abs { displacement } => (
                Opcode::PacketNetworkLoad8Abs,
                Some(displacement.cast_unsigned()),
            ),
            Self::PacketNetworkLoad8Ind => {
                (Opcode::PacketNetworkLoad8Ind, None)
            }
            Self::PacketNetworkLoad16BeAbs { displacement } => (
                Opcode::PacketNetworkLoad16BeAbs,
                Some(displacement.cast_unsigned()),
            ),
            Self::PacketNetworkLoad16BeInd => {
                (Opcode::PacketNetworkLoad16BeInd, None)
            }
            Self::PacketNetworkLoad32BeAbs { displacement } => (
                Opcode::PacketNetworkLoad32BeAbs,
                Some(displacement.cast_unsigned()),
            ),
            Self::PacketNetworkLoad32BeInd => {
                (Opcode::PacketNetworkLoad32BeInd, None)
            }
            Self::PacketDataStart => (Opcode::PacketDataStart, None),
            Self::PacketDataEnd => (Opcode::PacketDataEnd, None),
            Self::PacketDataRange { length } => {
                (Opcode::PacketDataRange, Some(length))
            }
            _ => return None,
        })
    }
}

/// One symbolic fixup of an interchange record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// The value added to the target's address.
    pub addend: i64,
    /// How the fixup is written.
    pub kind: RelocationKind,
    /// The byte the fixup is written at, in the record's own buffer.
    pub offset: u32,
    /// What the fixup names.
    pub target: RelocationTarget,
}

/// One interchange function record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// The alignment the body asks for.
    pub alignment: u32,
    /// The calling convention the body is entered by.
    pub call_conv: CallingConvention,
    /// What the record was in the source.
    pub callable_kind: CallableKind,
    /// The Pulley bytes of the body, and an empty value for a declaration.
    pub code: Option<Vec<u8>>,
    /// Whether the compiler instantiated this body for one item.
    pub compiler_instance: bool,
    /// The record's link visibility.
    pub linkage: Linkage,
    /// The symbol the record is linked under.
    pub name: String,
    /// The parameters the record is called with.
    pub params: Vec<AbiParam>,
    /// The fixups the body carries.
    pub relocations: Vec<Relocation>,
    /// The values the record answers.
    pub returns: Vec<AbiParam>,
}

/// One interchange data record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Data {
    /// The alignment the object asks for.
    pub alignment: u32,
    /// The initial bytes, and an empty value for a declaration.
    pub bytes: Option<Vec<u8>>,
    /// The object's link visibility.
    pub linkage: Linkage,
    /// The symbol the object is linked under.
    pub name: String,
    /// The fixups the initializer carries.
    pub relocations: Vec<Relocation>,
    /// Whether the object is thread-local.
    pub tls: bool,
    /// Whether a body writes the object.
    pub writable: bool,
}

/// Every interchange record one object carries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterchangeFragment {
    /// The data records.
    pub data: Vec<Data>,
    /// The function records.
    pub functions: Vec<Function>,
}

/// A retained callable and the untrusted request its value-level marker made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OffloadRoot {
    /// The callable's symbol.
    pub name: String,
    /// The request its marker made.
    pub request: Request,
}

/// One compiler-private relocatable object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    /// The crate the object was compiled from.
    pub crate_name: String,
    /// The relocatable semantic graph.
    pub domain: domain::Fragment,
    /// The symbol a run of the crate enters, where it names one.
    pub entry: Option<String>,
    /// The callables the final image keeps beyond its entry graph.
    pub offload_roots: Vec<OffloadRoot>,
    /// The interchange records.
    pub interchange: InterchangeFragment,
    /// Every host-call symbol and the closed-table name it imports.
    pub syscall_aliases: BTreeMap<String, String>,
    /// The work-lifecycle fragment, where the crate defines works.
    pub work: Option<work::Fragment>,
}
