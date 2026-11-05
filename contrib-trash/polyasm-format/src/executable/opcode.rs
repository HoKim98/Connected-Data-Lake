//! Closed, named opcode registry of the PolyASM executable ISA.
//!
//! Each row declares five things about one instruction: its wire tag, the
//! operand schema a decoder advances by, which register file each of its
//! operand slots names, how its immediate reaches the width it is used at,
//! and what it does to the guest's linear memory. The last three live here
//! because a table beside a registry goes incomplete in silence,
//! and this registry is the only place that knows the whole set. Every module
//! of this crate that answers such a question names the table it replaces and
//! the row that table leaves out. A running total of them stays out of this
//! file, because such a total is itself a number beside the registry that
//! every check skips.
//!
//! Every row states its banks and its immediate. Only the rows that touch
//! memory state an access, and an omitted access is itself the answer that
//! the instruction leaves memory alone. The other two carry zero such readings,
//! so they are required and a row that leaves one out fails to compile.

use crate::{
    access::{
        Access,
        AddressFamily::{Guarded, Indexed, Offset, Zero},
        AtomicAccess, CopyRun,
        Direction::{Read, ReadModifyWrite, Write},
        FloatAccess, IntegerAccess, Packing, Run,
        RunExtent::{Counted, Fixed},
        Span::{Eight, Four, One, Sixteen, SixtyFour, ThirtyTwo, Two},
        Touch, atomic, compares, copies, described, fills, float, integer,
        vector,
    },
    bank::Banks,
    executable::{AtomicOperation, ByteOrder},
    immediate::Immediate::{self, Signed, Unsigned},
    packed::Lane,
};

/// Operand schema attached to one named PolyASM instruction.
///
/// Every variant is a name and each carries zero payload. One did: the call
/// schemas were `RegistersTarget(u8)`, a family parameterised by an arity,
/// and the byte accepted two hundred and fifty-six values where four exist.
/// Every reader had to match it with a binding and answer arithmetic, and
/// every such match needed a catch-all arm for the two hundred and fifty-two
/// arities every row leaves unspelled — an arm that answers something for a
/// schema absent from the format. The four are named, so the catchalls are gone
/// and a reader that leaves one out fails to compile.
///
/// They are named `Record` rather than `Target` because what their trailing
/// four bytes reach is a record in the image's own table, which is the
/// distinction [`crate::signature`] already draws between the `(target)` source
/// and the `(record)` one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum OperandLayout {
    None,
    Site,
    Target,
    Record,
    OneRegisterRecord,
    TwoRegistersRecord,
    ThreeRegistersRecord,
    FourRegistersRecord,
    Register,
    RegisterIndirect,
    RegisterTarget,
    RegisterDisplacement,
    RegisterRelocation,
    TwoRegistersTarget,
    RegisterImmediate8Target,
    RegisterImmediate32Target,
    SteppedTarget,
    JumpTable,
    TwoRegisters,
    RegisterI8,
    RegisterI16,
    RegisterI32,
    RegisterI64,
    RegisterF64,
    PackedRegisters,
    PackedU6,
    TwoRegistersU8,
    TwoRegistersI8,
    TwoRegistersU32,
    AccumulateRegisters,
    SelectRegisters,
    WideMultiply,
    CountedCopy,
    CountedFill,
    CountedCompare,
    AddressOffsetLoad,
    AddressOffsetStore,
    AddressGuardedLoad,
    AddressGuardedStore,
    AddressIndexedLoad,
    AddressIndexedStore,
    U32,
    TwoU16,
    SyscallId,
    /// Operands of the official eDMA builtin `e-pipe::run-host-raw`; the
    /// `EpipeRunHost` opcode row states the rule it follows.
    EpipeRunHost,
    RuntimeWorkRead,
    RuntimeWorkAbort,
    RuntimeWorkWake,
    RuntimeWorkWakeCurrent,
    /// One full integer value written to an invocation-private slot.
    IntegerSpill,
    /// One full integer value read from an invocation-private slot.
    IntegerRestore,
    /// Packet context, answer register, and signed constant displacement.
    PacketAbsolute,
    /// Packet context, answer register, and precomputed offset register.
    PacketIndirect,
    /// Packet context and one provenance-preserving boundary answer.
    PacketBoundary,
    /// A predicate preserving two packet boundaries and a constant length.
    PacketRange,
    /// One integer register read and written, and an unsigned constant.
    ///
    /// The one schema whose register slot is both an operand and the
    /// destination. Every other two-name schema spells the two apart, and
    /// this exists because a row that reads and writes one cell is a
    /// different instruction on a real machine — a read-modify-write of the
    /// cell in place, against a load, an arithmetic step and a store back.
    AccumulateU32,

    RegisterU32,
    RegisterU128,
    ThreeRegisters,
    ThreeRegistersU8,
    ThreeRegistersU128,
    SixRegisters,
    AtomicLoad,
    AtomicStore,
    Atomic,
}

#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro define_opcodes {
    (
        $($name:ident = $tag:literal => $layout:ident
            => $banks:tt => $immediate:expr
            $(, $packed:expr)? $(=> $access:expr)?;)+
    ) => {
        /// A named instruction in the public PolyASM executable ISA.
        ///
        /// `#[repr(u16)]` because a tag is two bytes on the wire, and the
        /// standard conversions come from `num_enum` so a consumer holding a
        /// number reaches for [`TryFrom`] and one holding a variant reaches
        /// for [`Into`].
        ///
        /// [`Opcode::from_tag`] and [`Opcode::tag`] stay beside them because
        /// both are `const fn` and this format decodes inside `const` items.
        /// Both are the first statement of the numbers, because both are
        /// written by this macro out of the one list of rows below.
        #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, ::num_enum::IntoPrimitive, ::num_enum::TryFromPrimitive, ::num_enum::UnsafeFromPrimitive)]
        #[repr(u16)]
        pub enum Opcode { $($name = $tag,)+ }

        impl Opcode {
            /// Every row of the registry, in registry order.
            ///
            /// The walk a reader takes over the rows themselves, in place of
            /// a walk over every two-byte tag.
            pub const EVERY: [Self; [$(Self::$name),+].len()] = [$(Self::$name),+];

            /// Decodes one independent PolyASM wire tag.
            pub const fn from_tag(tag: u16) -> Option<Self> {
                match tag { $($tag => Some(Self::$name),)+ _ => None }
            }

            /// Returns this instruction's independent PolyASM wire tag.
            ///
            /// An exhaustive match rather than a read of the `repr`, so this is
            /// the exact inverse of [`Opcode::from_tag`] and a variant given
            /// a new number changes both directions at once. A cast would
            /// keep answering the number before a renumbering and the
            /// image would decode as some other instruction.
            #[inline]
            pub const fn tag(self) -> u16 {
                match self { $(Self::$name => $tag,)+ }
            }

            /// Answers what this instruction does to the guest's linear
            /// memory, or `None` where it leaves memory alone.
            ///
            /// Declared beside the opcode rather than derived from it. Three
            /// times a table outside the registry claimed to describe which
            /// opcodes touch memory, and three times it is wrong in a way
            /// every check missed: a range whose end named the first opcode of
            /// the family it meant to include, a family list that gained the
            /// registry's fourth guarded run only after ten opcodes is
            /// answering "leaves memory alone", and a completeness check built on
            /// [`OperandLayout`], which fell short while a guarded
            /// floating-point load addressed memory carrying `RegisterU32`,
            /// the constant schema. Every one of those is a second statement
            /// of the registry that drifted from it, and the last of them was
            /// also a schema wearing two roles.
            ///
            /// Threading the answer through this macro removes the second
            /// statement. An opcode added with this column empty answers `None` because
            /// the row said so, rather than because a table failed to reach it.
            pub const fn access(self) -> Option<Access> {
                match self.touch() {
                    Some(Touch::Access(access)) => Some(access),
                    Some(Touch::Run(_) | Touch::Described) | None => None,
                }
            }

            /// Answers the run of guest bytes this instruction moves, or
            /// `None` where it moves zero runs.
            ///
            /// The other reading of the same column [`Opcode::access`] reads,
            /// and the reason that column carries a [`Touch`] rather than an
            /// [`Access`]. Such a row names zero widths, zero byte orders and zero
            /// value kind, so it stays out of the access spelling; giving it a
            /// column of its own instead would have made "the row said
            /// silent about memory" stop meaning "the row leaves memory alone",
            /// which is the single property the memory column exists to hold.
            pub const fn run(self) -> Option<Run> {
                match self.touch() {
                    Some(Touch::Run(run)) => Some(run),
                    Some(Touch::Access(_) | Touch::Described) | None => None,
                }
            }

            /// Answers what this instruction does to the guest's linear
            /// memory, exactly as its row declares it.
            ///
            /// The whole memory column, before either reading of it. A
            /// consumer asking "does this row touch memory at all" asks here
            /// and gets one answer; the two calls beside it exist because
            /// almost every consumer wants one of the two shapes and would
            /// otherwise match a variant away at every site.
            pub const fn touch(self) -> Option<Touch> {
                match self {
                    $(Self::$name => define_opcodes!(@access $($access)?),)+
                }
            }

            /// Answers which register file each of this instruction's
            /// operand slots names.
            ///
            /// Declared beside the opcode and **required**, which is the
            /// one way this differs from [`Opcode::access`]. A row that says
            /// silence about memory is stating that it leaves memory alone; a row
            /// silent about banks would be stating zero facts, and
            /// every consumer would be back to reading the file off the
            /// opcode's spelling. `Feq32` writes an integer and its name keeps
            /// silent on it.
            ///
            /// A hundred and thirty rows name more than one file, so
            /// this is per slot rather than per opcode, and `FSelect32` is why
            /// a destination paired with a source falls short too: its
            /// condition is an integer sitting between three floats.
            ///
            /// The column is spelled as tokens — one file per slot, `_` for a
            /// slot that names zero registers — and this is one of its two readings.
            /// The other is [`crate::bank_file`], which reads the same tokens
            /// as the type a row's register operand carries, so what a
            /// machine asks here and what the compiler holds a field to are
            /// the one statement.
            pub const fn banks(self) -> Banks {
                match self {
                    $(Self::$name => $crate::bank_slots!($banks),)+
                }
            }

            /// Answers how this instruction's immediate reaches the
            /// width it is used at, or `None` where it carries zero immediates.
            ///
            /// Declared beside the opcode and required, for the reason
            /// [`Opcode::banks`] is. The schema states how many bytes the
            /// field takes and stops: `Xadd64U32` and `Xband64S32` are one
            /// schema, one field width and two readings of the same four
            /// bytes, and only the spelling of the name separates them.
            ///
            /// Four schemas carry more than one answer, so every reading of the
            /// schema falls short. A consumer that wrote the separation down
            /// beside the registry wrote it short: the eBPF lowering's list
            /// of signed spellings held six of the eight and folded a
            /// multiply by minus one as four thousand million.
            pub const fn immediate(self) -> Option<Immediate> {
                match self {
                    $(Self::$name => $immediate,)+
                }
            }

            /// Answers the lane this instruction's immediate indexes, or
            /// `None` where it indexes zero lanes.
            ///
            /// Declared beside the opcode and optional, the way
            /// [`Opcode::access`] is and for the same reason: a row that says
            /// silence here indexes zero lanes, which is the ordinary case for
            /// every scalar step and for most packed ones.
            ///
            /// The facts that live here are the ones a machine finds here
            /// alone. `VInsertX8` and `VInsertX64` share a schema and
            /// a bank list and write different numbers of bytes into
            /// different numbers of lanes, and `XExtractV8x16` is one row
            /// where `simd128` has a signed instruction and an unsigned one.
            pub const fn packed(self) -> Option<Lane> {
                match self {
                    $(Self::$name => define_opcodes!(@packed $($packed)?),)+
                }
            }

            /// Returns the named operand schema owned by this opcode.
            #[doc(hidden)]
            pub const fn operand_layout(self) -> OperandLayout {
                match self {
                    $(Self::$name => OperandLayout::$layout,)+
                }
            }
        }
    },
    (@access) => { None },
    (@access $access:expr) => { Some($access) },
    (@packed) => { None },
    (@packed $packed:expr) => { Some($packed) },
}

/// Hands the whole row list to one macro of the caller's naming.
///
/// Exported because the rows are the one statement of what instructions
/// exist, and a consumer that spelled its own list beside them would hold a
/// second one that goes short the moment a row is added. `polytime-core`
/// derives one emission method per row from this, so a machine that leaves a
/// row unanswered is named by the compiler rather than by a table.
#[rustc_macro_transparency = "semiopaque"]
pub macro opcode_registry {
    ($macro:ident) => {
        $macro! {
                Nop = 4096 => None => [] => None;
                Ret = 4097 => None => [] => None;
                Call = 4098 => Record => [] => None;
                Call1 = 4099 => OneRegisterRecord => [Integer] => None;
                Call2 = 4100 => TwoRegistersRecord => [Integer Integer] => None;
                Call3 = 4101 => ThreeRegistersRecord => [Integer Integer Integer] => None;
                Call4 = 4102 => FourRegistersRecord => [Integer Integer Integer Integer] => None;
                CallIndirect = 4103 => RegisterIndirect => [Integer]
                    => None;
                Jump = 4104 => Target => [] => None;
                BrIf = 4106 => RegisterTarget => [Integer] => None;
                BrIfNot = 4107 => RegisterTarget => [Integer] => None;
                BrIfXeq32 = 4108 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXneq32 = 4109 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXslt32 = 4110 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXslteq32 = 4111 => TwoRegistersTarget => [Integer Integer]
                    => None;
                BrIfXult32 = 4112 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXulteq32 = 4113 => TwoRegistersTarget => [Integer Integer]
                    => None;
                BrIfXeq64 = 4114 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXneq64 = 4115 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXslt64 = 4116 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXslteq64 = 4117 => TwoRegistersTarget => [Integer Integer]
                    => None;
                BrIfXult64 = 4118 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXulteq64 = 4119 => TwoRegistersTarget => [Integer Integer]
                    => None;
                BrIfXeq32I8 = 4120 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXeq32I32 = 4121 => RegisterImmediate32Target => [Integer]
                    => Some(Signed);
                BrIfXneq32I8 = 4122 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXneq32I32 = 4123 => RegisterImmediate32Target => [Integer]
                    => Some(Signed);
                BrIfXslt32I8 = 4124 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXslt32I32 = 4125 => RegisterImmediate32Target => [Integer]
                    => Some(Signed);
                BrIfXsgt32I8 = 4126 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXsgt32I32 = 4127 => RegisterImmediate32Target => [Integer]
                    => Some(Signed);
                BrIfXslteq32I8 = 4128 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXslteq32I32 = 4129 => RegisterImmediate32Target
                    => [Integer]
                    => Some(Signed);
                BrIfXsgteq32I8 = 4130 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXsgteq32I32 = 4131 => RegisterImmediate32Target
                    => [Integer]
                    => Some(Signed);
                BrIfXult32U8 = 4132 => RegisterImmediate8Target => [Integer]
                    => Some(Unsigned);
                BrIfXult32U32 = 4133 => RegisterImmediate32Target => [Integer]
                    => Some(Unsigned);
                BrIfXulteq32U8 = 4134 => RegisterImmediate8Target => [Integer]
                    => Some(Unsigned);
                BrIfXulteq32U32 = 4135 => RegisterImmediate32Target
                    => [Integer]
                    => Some(Unsigned);
                BrIfXugt32U8 = 4136 => RegisterImmediate8Target => [Integer]
                    => Some(Unsigned);
                BrIfXugt32U32 = 4137 => RegisterImmediate32Target => [Integer]
                    => Some(Unsigned);
                BrIfXugteq32U8 = 4138 => RegisterImmediate8Target => [Integer]
                    => Some(Unsigned);
                BrIfXugteq32U32 = 4139 => RegisterImmediate32Target
                    => [Integer]
                    => Some(Unsigned);
                BrIfXeq64I8 = 4140 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXeq64I32 = 4141 => RegisterImmediate32Target => [Integer]
                    => Some(Signed);
                BrIfXneq64I8 = 4142 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXneq64I32 = 4143 => RegisterImmediate32Target => [Integer]
                    => Some(Signed);
                BrIfXslt64I8 = 4144 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXslt64I32 = 4145 => RegisterImmediate32Target => [Integer]
                    => Some(Signed);
                BrIfXsgt64I8 = 4146 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXsgt64I32 = 4147 => RegisterImmediate32Target => [Integer]
                    => Some(Signed);
                BrIfXslteq64I8 = 4148 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXslteq64I32 = 4149 => RegisterImmediate32Target
                    => [Integer]
                    => Some(Signed);
                BrIfXsgteq64I8 = 4150 => RegisterImmediate8Target => [Integer]
                    => Some(Signed);
                BrIfXsgteq64I32 = 4151 => RegisterImmediate32Target
                    => [Integer]
                    => Some(Signed);
                BrIfXult64U8 = 4152 => RegisterImmediate8Target => [Integer]
                    => Some(Unsigned);
                BrIfXult64U32 = 4153 => RegisterImmediate32Target => [Integer]
                    => Some(Unsigned);
                BrIfXulteq64U8 = 4154 => RegisterImmediate8Target => [Integer]
                    => Some(Unsigned);
                BrIfXulteq64U32 = 4155 => RegisterImmediate32Target
                    => [Integer]
                    => Some(Unsigned);
                BrIfXugt64U8 = 4156 => RegisterImmediate8Target => [Integer]
                    => Some(Unsigned);
                BrIfXugt64U32 = 4157 => RegisterImmediate32Target => [Integer]
                    => Some(Unsigned);
                BrIfXugteq64U8 = 4158 => RegisterImmediate8Target => [Integer]
                    => Some(Unsigned);
                BrIfXugteq64U32 = 4159 => RegisterImmediate32Target
                    => [Integer]
                    => Some(Unsigned);
                BrTable32 = 4160 => JumpTable => [Integer] => Some(Unsigned);
                Xmov = 4161 => TwoRegisters => [Integer Integer] => None;
                Xzero = 4162 => Register => [Integer] => None;
                Xone = 4163 => Register => [Integer] => None;
                Xconst8 = 4164 => RegisterI8 => [Integer] => Some(Signed);
                Xconst16 = 4165 => RegisterI16 => [Integer] => Some(Signed);
                Xconst32 = 4166 => RegisterI32 => [Integer] => Some(Signed);
                Xconst64 = 4167 => RegisterI64 => [Integer] => Some(Signed);
                Xadd32 = 4168 => PackedRegisters => [Integer Integer Integer] => None;
                Xadd32U8 = 4169 => TwoRegistersU8 => [Integer Integer]
                    => Some(Unsigned);
                Xadd32U32 = 4170 => TwoRegistersU32 => [Integer Integer]
                    => Some(Unsigned);
                Xadd64 = 4171 => PackedRegisters => [Integer Integer Integer] => None;
                Xadd64U8 = 4172 => TwoRegistersU8 => [Integer Integer]
                    => Some(Unsigned);
                Xadd64U32 = 4173 => TwoRegistersU32 => [Integer Integer]
                    => Some(Unsigned);
                Xmadd32 = 4174 => AccumulateRegisters => [Integer Integer Integer Integer] => None;
                Xmadd64 = 4175 => AccumulateRegisters => [Integer Integer Integer Integer] => None;
                Xsub32 = 4176 => PackedRegisters => [Integer Integer Integer] => None;
                Xsub32U8 = 4177 => TwoRegistersU8 => [Integer Integer]
                    => Some(Unsigned);
                Xsub32U32 = 4178 => TwoRegistersU32 => [Integer Integer]
                    => Some(Unsigned);
                Xsub64 = 4179 => PackedRegisters => [Integer Integer Integer] => None;
                Xsub64U8 = 4180 => TwoRegistersU8 => [Integer Integer]
                    => Some(Unsigned);
                Xsub64U32 = 4181 => TwoRegistersU32 => [Integer Integer]
                    => Some(Unsigned);
                XMul32 = 4182 => PackedRegisters => [Integer Integer Integer] => None;
                Xmul32S8 = 4183 => TwoRegistersI8 => [Integer Integer]
                    => Some(Signed);
                Xmul32S32 = 4184 => TwoRegistersU32 => [Integer Integer]
                    => Some(Signed);
                XMul64 = 4185 => PackedRegisters => [Integer Integer Integer] => None;
                Xmul64S8 = 4186 => TwoRegistersI8 => [Integer Integer]
                    => Some(Signed);
                Xmul64S32 = 4187 => TwoRegistersU32 => [Integer Integer]
                    => Some(Signed);
                Xctz32 = 4188 => TwoRegisters => [Integer Integer] => None;
                Xctz64 = 4189 => TwoRegisters => [Integer Integer] => None;
                Xclz32 = 4190 => TwoRegisters => [Integer Integer] => None;
                Xclz64 = 4191 => TwoRegisters => [Integer Integer] => None;
                Xpopcnt32 = 4192 => TwoRegisters => [Integer Integer] => None;
                Xpopcnt64 = 4193 => TwoRegisters => [Integer Integer] => None;
                Xrotl32 = 4194 => PackedRegisters => [Integer Integer Integer] => None;
                Xrotl64 = 4195 => PackedRegisters => [Integer Integer Integer] => None;
                Xrotr32 = 4196 => PackedRegisters => [Integer Integer Integer] => None;
                Xrotr64 = 4197 => PackedRegisters => [Integer Integer Integer] => None;
                Xshl32 = 4198 => PackedRegisters => [Integer Integer Integer] => None;
                Xshr32S = 4199 => PackedRegisters => [Integer Integer Integer] => None;
                Xshr32U = 4200 => PackedRegisters => [Integer Integer Integer] => None;
                Xshl64 = 4201 => PackedRegisters => [Integer Integer Integer] => None;
                Xshr64S = 4202 => PackedRegisters => [Integer Integer Integer] => None;
                Xshr64U = 4203 => PackedRegisters => [Integer Integer Integer] => None;
                Xshl32U6 = 4204 => PackedU6 => [Integer Integer] => Some(Unsigned);
                Xshr32SU6 = 4205 => PackedU6 => [Integer Integer] => Some(Unsigned);
                Xshr32UU6 = 4206 => PackedU6 => [Integer Integer] => Some(Unsigned);
                Xshl64U6 = 4207 => PackedU6 => [Integer Integer] => Some(Unsigned);
                Xshr64SU6 = 4208 => PackedU6 => [Integer Integer] => Some(Unsigned);
                Xshr64UU6 = 4209 => PackedU6 => [Integer Integer] => Some(Unsigned);
                Xneg32 = 4210 => TwoRegisters => [Integer Integer] => None;
                Xneg64 = 4211 => TwoRegisters => [Integer Integer] => None;
                Xeq64 = 4212 => PackedRegisters => [Integer Integer Integer] => None;
                Xneq64 = 4213 => PackedRegisters => [Integer Integer Integer] => None;
                Xslt64 = 4214 => PackedRegisters => [Integer Integer Integer] => None;
                Xslteq64 = 4215 => PackedRegisters => [Integer Integer Integer] => None;
                Xult64 = 4216 => PackedRegisters => [Integer Integer Integer] => None;
                Xulteq64 = 4217 => PackedRegisters => [Integer Integer Integer] => None;
                Xeq32 = 4218 => PackedRegisters => [Integer Integer Integer] => None;
                Xneq32 = 4219 => PackedRegisters => [Integer Integer Integer] => None;
                Xslt32 = 4220 => PackedRegisters => [Integer Integer Integer] => None;
                Xslteq32 = 4221 => PackedRegisters => [Integer Integer Integer] => None;
                Xult32 = 4222 => PackedRegisters => [Integer Integer Integer] => None;
                Xulteq32 = 4223 => PackedRegisters => [Integer Integer Integer] => None;
                XLoad8U32O32 = 4224 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: One,
                        signed: false, order: ByteOrder::Little });
                XLoad8S32O32 = 4225 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: One,
                        signed: true, order: ByteOrder::Little });
                XLoad16LeU32O32 = 4226 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Little });
                XLoad16LeS32O32 = 4227 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: Two,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeO32 = 4228 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Little });
                XLoad64LeO32 = 4229 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XStore8O32 = 4230 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Offset, address_bytes: 4, width: One,
                        signed: false, order: ByteOrder::Little });
                XStore16LeO32 = 4231 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Offset, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Little });
                XStore32LeO32 = 4232 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Offset, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Little });
                XStore64LeO32 = 4233 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Offset, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XLoad8U32Z = 4234 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Zero, address_bytes: 4, width: One,
                        signed: false, order: ByteOrder::Little });
                XLoad8S32Z = 4235 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Zero, address_bytes: 4, width: One,
                        signed: true, order: ByteOrder::Little });
                XLoad16LeU32Z = 4236 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Zero, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Little });
                XLoad16LeS32Z = 4237 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Zero, address_bytes: 4, width: Two,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeZ = 4238 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Zero, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Little });
                XLoad64LeZ = 4239 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Zero, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XStore8Z = 4240 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Zero, address_bytes: 4, width: One,
                        signed: false, order: ByteOrder::Little });
                XStore16LeZ = 4241 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Zero, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Little });
                XStore32LeZ = 4242 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Zero, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Little });
                XStore64LeZ = 4243 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Zero, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XLoad8U32G32 = 4244 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: One,
                        signed: false, order: ByteOrder::Little });
                XLoad8S32G32 = 4245 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: One,
                        signed: true, order: ByteOrder::Little });
                XLoad16LeU32G32 = 4246 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Little });
                XLoad16LeS32G32 = 4247 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: Two,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeG32 = 4248 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Little });
                XLoad64LeG32 = 4249 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XStore8G32 = 4250 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 4, width: One,
                        signed: false, order: ByteOrder::Little });
                XStore16LeG32 = 4251 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Little });
                XStore32LeG32 = 4252 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Little });
                XStore64LeG32 = 4253 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XLoad8U32G32Bne = 4254 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: One,
                        signed: false, order: ByteOrder::Little });
                XLoad8S32G32Bne = 4255 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: One,
                        signed: true, order: ByteOrder::Little });
                XLoad16LeU32G32Bne = 4256 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Little });
                XLoad16LeS32G32Bne = 4257 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: Two,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeG32Bne = 4258 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Little });
                XLoad64LeG32Bne = 4259 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XStore8G32Bne = 4260 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 4, width: One,
                        signed: false, order: ByteOrder::Little });
                XStore16LeG32Bne = 4261 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Little });
                XStore32LeG32Bne = 4262 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Little });
                XStore64LeG32Bne = 4263 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Little });
                PushFrame = 4264 => None => [] => None;
                PopFrame = 4265 => None => [] => None;
                PushFrameSave = 4266 => TwoU16 => []
                    => Some(Unsigned);
                PopFrameRestore = 4267 => TwoU16 => []
                    => Some(Unsigned);
                StackAlloc32 = 4268 => U32 => [] => Some(Unsigned);
                StackFree32 = 4269 => U32 => [] => Some(Unsigned);
                Zext8 = 4270 => TwoRegisters => [Integer Integer] => None;
                Zext16 = 4271 => TwoRegisters => [Integer Integer] => None;
                Zext32 = 4272 => TwoRegisters => [Integer Integer] => None;
                Sext8 = 4273 => TwoRegisters => [Integer Integer] => None;
                Sext16 = 4274 => TwoRegisters => [Integer Integer] => None;
                Sext32 = 4275 => TwoRegisters => [Integer Integer] => None;
                XAbs32 = 4276 => TwoRegisters => [Integer Integer] => None;
                XAbs64 = 4277 => TwoRegisters => [Integer Integer] => None;
                XDiv32S = 4278 => PackedRegisters => [Integer Integer Integer] => None;
                XDiv64S = 4279 => PackedRegisters => [Integer Integer Integer] => None;
                XDiv32U = 4280 => PackedRegisters => [Integer Integer Integer] => None;
                XDiv64U = 4281 => PackedRegisters => [Integer Integer Integer] => None;
                XRem32S = 4282 => PackedRegisters => [Integer Integer Integer] => None;
                XRem64S = 4283 => PackedRegisters => [Integer Integer Integer] => None;
                XRem32U = 4284 => PackedRegisters => [Integer Integer Integer] => None;
                XRem64U = 4285 => PackedRegisters => [Integer Integer Integer] => None;
                XBand32 = 4286 => PackedRegisters => [Integer Integer Integer] => None;
                Xband32S8 = 4287 => TwoRegistersI8 => [Integer Integer]
                    => Some(Signed);
                Xband32S32 = 4288 => TwoRegistersU32 => [Integer Integer]
                    => Some(Signed);
                XBand64 = 4289 => PackedRegisters => [Integer Integer Integer] => None;
                Xband64S8 = 4290 => TwoRegistersI8 => [Integer Integer]
                    => Some(Signed);
                Xband64S32 = 4291 => TwoRegistersU32 => [Integer Integer]
                    => Some(Signed);
                XBor32 = 4292 => PackedRegisters => [Integer Integer Integer] => None;
                Xbor32S8 = 4293 => TwoRegistersI8 => [Integer Integer]
                    => Some(Signed);
                Xbor32S32 = 4294 => TwoRegistersU32 => [Integer Integer]
                    => Some(Signed);
                XBor64 = 4295 => PackedRegisters => [Integer Integer Integer] => None;
                Xbor64S8 = 4296 => TwoRegistersI8 => [Integer Integer]
                    => Some(Signed);
                Xbor64S32 = 4297 => TwoRegistersU32 => [Integer Integer]
                    => Some(Signed);
                XBxor32 = 4298 => PackedRegisters => [Integer Integer Integer] => None;
                Xbxor32S8 = 4299 => TwoRegistersI8 => [Integer Integer]
                    => Some(Signed);
                Xbxor32S32 = 4300 => TwoRegistersU32 => [Integer Integer]
                    => Some(Signed);
                XBxor64 = 4301 => PackedRegisters => [Integer Integer Integer] => None;
                Xbxor64S8 = 4302 => TwoRegistersI8 => [Integer Integer]
                    => Some(Signed);
                Xbxor64S32 = 4303 => TwoRegistersU32 => [Integer Integer]
                    => Some(Signed);
                XBnot32 = 4304 => TwoRegisters => [Integer Integer] => None;
                XBnot64 = 4305 => TwoRegisters => [Integer Integer] => None;
                Xmin32U = 4306 => PackedRegisters => [Integer Integer Integer] => None;
                Xmin32S = 4307 => PackedRegisters => [Integer Integer Integer] => None;
                Xmax32U = 4308 => PackedRegisters => [Integer Integer Integer] => None;
                Xmax32S = 4309 => PackedRegisters => [Integer Integer Integer] => None;
                Xmin64U = 4310 => PackedRegisters => [Integer Integer Integer] => None;
                Xmin64S = 4311 => PackedRegisters => [Integer Integer Integer] => None;
                Xmax64U = 4312 => PackedRegisters => [Integer Integer Integer] => None;
                Xmax64S = 4313 => PackedRegisters => [Integer Integer Integer] => None;
                XSelect32 = 4314 => SelectRegisters => [Integer Integer Integer Integer] => None;
                XSelect64 = 4315 => SelectRegisters => [Integer Integer Integer Integer] => None;
                Trap = 4316 => Site => [] => None;
                CallIndirectHost = 4317 => SyscallId => []
                    => Some(Unsigned);
                Xpcadd = 4318 => RegisterDisplacement => [Integer] => None;
                XmovFp = 4319 => Register => [Integer] => None;
                XmovLr = 4320 => Register => [Integer] => None;
                Bswap32 = 4321 => TwoRegisters => [Integer Integer] => None;
                Bswap64 = 4322 => TwoRegisters => [Integer Integer] => None;
                Xadd32UoverflowTrap = 4323 => PackedRegisters => [Integer Integer Integer]
                    => None;
                Xadd64UoverflowTrap = 4324 => PackedRegisters => [Integer Integer Integer]
                    => None;
                XMulHi64S = 4325 => PackedRegisters => [Integer Integer Integer] => None;
                XMulHi64U = 4326 => PackedRegisters => [Integer Integer Integer] => None;
                Xbmask32 = 4327 => TwoRegisters => [Integer Integer] => None;
                Xbmask64 = 4328 => TwoRegisters => [Integer Integer] => None;
                XLoad16BeU32O32 = 4329 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Big });
                XLoad16BeS32O32 = 4330 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: Two,
                        signed: true, order: ByteOrder::Big });
                XLoad32BeO32 = 4331 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Big });
                XLoad64BeO32 = 4332 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Big });
                XStore16BeO32 = 4333 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Offset, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Big });
                XStore32BeO32 = 4334 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Offset, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Big });
                XStore64BeO32 = 4335 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Offset, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Big });
                Fload32BeO32 = 4336 => AddressOffsetLoad
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Read, family: Offset, address_bytes: 4,
                        width: Four, order: ByteOrder::Big });
                Fload64BeO32 = 4337 => AddressOffsetLoad
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Read, family: Offset, address_bytes: 4,
                        width: Eight, order: ByteOrder::Big });
                Fstore32BeO32 = 4338 => AddressOffsetStore
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Write, family: Offset, address_bytes: 4,
                        width: Four, order: ByteOrder::Big });
                Fstore64BeO32 = 4339 => AddressOffsetStore
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Write, family: Offset, address_bytes: 4,
                        width: Eight, order: ByteOrder::Big });
                Fload32LeO32 = 4340 => AddressOffsetLoad
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Read, family: Offset, address_bytes: 4,
                        width: Four, order: ByteOrder::Little });
                Fload64LeO32 = 4341 => AddressOffsetLoad
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Read, family: Offset, address_bytes: 4,
                        width: Eight, order: ByteOrder::Little });
                Fstore32LeO32 = 4342 => AddressOffsetStore
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Write, family: Offset, address_bytes: 4,
                        width: Four, order: ByteOrder::Little });
                Fstore64LeO32 = 4343 => AddressOffsetStore
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Write, family: Offset, address_bytes: 4,
                        width: Eight, order: ByteOrder::Little });
                Fload32LeZ = 4344 => AddressOffsetLoad => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Read, family: Zero, address_bytes: 4,
                        width: Four, order: ByteOrder::Little });
                Fload64LeZ = 4345 => AddressOffsetLoad => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Read, family: Zero, address_bytes: 4,
                        width: Eight, order: ByteOrder::Little });
                Fstore32LeZ = 4346 => AddressOffsetStore
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Write, family: Zero, address_bytes: 4,
                        width: Four, order: ByteOrder::Little });
                Fstore64LeZ = 4347 => AddressOffsetStore
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Write, family: Zero, address_bytes: 4,
                        width: Eight, order: ByteOrder::Little });
                Fload32LeG32 = 4348 => AddressGuardedLoad
                    => [Float Integer Integer Integer]
                    => Some(Unsigned)
                    => float(FloatAccess {
                        direction: Read, family: Guarded, address_bytes: 4,
                        width: Four, order: ByteOrder::Little });
                Fload64LeG32 = 4349 => AddressGuardedLoad
                    => [Float Integer Integer Integer]
                    => Some(Unsigned)
                    => float(FloatAccess {
                        direction: Read, family: Guarded, address_bytes: 4,
                        width: Eight, order: ByteOrder::Little });
                Fstore32LeG32 = 4350 => AddressGuardedStore
                    => [Float Integer Integer Integer]
                    => Some(Unsigned)
                    => float(FloatAccess {
                        direction: Write, family: Guarded, address_bytes: 4,
                        width: Four, order: ByteOrder::Little });
                Fstore64LeG32 = 4351 => AddressGuardedStore
                    => [Float Integer Integer Integer]
                    => Some(Unsigned)
                    => float(FloatAccess {
                        direction: Write, family: Guarded, address_bytes: 4,
                        width: Eight, order: ByteOrder::Little });
                VLoad128O32 = 4352 => AddressOffsetLoad
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Offset,
                        address_bytes: 4,
                        width: Sixteen,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                Vstore128LeO32 = 4353 => AddressOffsetStore
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Write,
                        family: Offset,
                        address_bytes: 4,
                        width: Sixteen,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VLoad128Z = 4354 => AddressOffsetLoad => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Zero,
                        address_bytes: 4,
                        width: Sixteen,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                Vstore128LeZ = 4355 => AddressOffsetStore
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Write,
                        family: Zero,
                        address_bytes: 4,
                        width: Sixteen,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VLoad128G32 = 4356 => AddressGuardedLoad
                    => [Vector Integer Integer Integer]
                    => Some(Unsigned)
                    => vector(Packing {
                        direction: Read,
                        family: Guarded,
                        address_bytes: 4,
                        width: Sixteen,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                Vstore128LeG32 = 4357 => AddressGuardedStore
                    => [Vector Integer Integer Integer]
                    => Some(Unsigned)
                    => vector(Packing {
                        direction: Write,
                        family: Guarded,
                        address_bytes: 4,
                        width: Sixteen,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                Fmov = 4358 => TwoRegisters => [Float Float] => None;
                Vmov = 4359 => TwoRegisters => [Vector Vector] => None;
                BitcastIntFromFloat32 = 4360 => TwoRegisters
                    => [Integer Float]
                    => None;
                BitcastIntFromFloat64 = 4361 => TwoRegisters
                    => [Integer Float]
                    => None;
                BitcastFloatFromInt32 = 4362 => TwoRegisters
                    => [Float Integer]
                    => None;
                BitcastFloatFromInt64 = 4363 => TwoRegisters
                    => [Float Integer]
                    => None;
                FConst32 = 4364 => RegisterU32 => [Float] => Some(Unsigned);
                FConst64 = 4365 => RegisterF64 => [Float] => Some(Unsigned);
                Feq32 = 4366 => ThreeRegisters => [Integer Float Float]
                    => None;
                Fneq32 = 4367 => ThreeRegisters => [Integer Float Float]
                    => None;
                Flt32 = 4368 => ThreeRegisters => [Integer Float Float]
                    => None;
                Flteq32 = 4369 => ThreeRegisters => [Integer Float Float]
                    => None;
                Feq64 = 4370 => ThreeRegisters => [Integer Float Float]
                    => None;
                Fneq64 = 4371 => ThreeRegisters => [Integer Float Float]
                    => None;
                Flt64 = 4372 => ThreeRegisters => [Integer Float Float]
                    => None;
                Flteq64 = 4373 => ThreeRegisters => [Integer Float Float]
                    => None;
                FSelect32 = 4374 => SelectRegisters
                    => [Float Integer Float Float]
                    => None;
                FSelect64 = 4375 => SelectRegisters
                    => [Float Integer Float Float]
                    => None;
                F32FromF64 = 4376 => TwoRegisters => [Float Float] => None;
                F64FromF32 = 4377 => TwoRegisters => [Float Float] => None;
                F32FromX32S = 4378 => TwoRegisters => [Float Integer]
                    => None;
                F32FromX32U = 4379 => TwoRegisters => [Float Integer]
                    => None;
                F32FromX64S = 4380 => TwoRegisters => [Float Integer]
                    => None;
                F32FromX64U = 4381 => TwoRegisters => [Float Integer]
                    => None;
                F64FromX32S = 4382 => TwoRegisters => [Float Integer]
                    => None;
                F64FromX32U = 4383 => TwoRegisters => [Float Integer]
                    => None;
                F64FromX64S = 4384 => TwoRegisters => [Float Integer]
                    => None;
                F64FromX64U = 4385 => TwoRegisters => [Float Integer]
                    => None;
                X32FromF32S = 4386 => TwoRegisters => [Integer Float]
                    => None;
                X32FromF32U = 4387 => TwoRegisters => [Integer Float]
                    => None;
                X32FromF64S = 4388 => TwoRegisters => [Integer Float]
                    => None;
                X32FromF64U = 4389 => TwoRegisters => [Integer Float]
                    => None;
                X64FromF32S = 4390 => TwoRegisters => [Integer Float]
                    => None;
                X64FromF32U = 4391 => TwoRegisters => [Integer Float]
                    => None;
                X64FromF64S = 4392 => TwoRegisters => [Integer Float]
                    => None;
                X64FromF64U = 4393 => TwoRegisters => [Integer Float]
                    => None;
                X32FromF32SSat = 4394 => TwoRegisters => [Integer Float]
                    => None;
                X32FromF32USat = 4395 => TwoRegisters => [Integer Float]
                    => None;
                X32FromF64SSat = 4396 => TwoRegisters => [Integer Float]
                    => None;
                X32FromF64USat = 4397 => TwoRegisters => [Integer Float]
                    => None;
                X64FromF32SSat = 4398 => TwoRegisters => [Integer Float]
                    => None;
                X64FromF32USat = 4399 => TwoRegisters => [Integer Float]
                    => None;
                X64FromF64SSat = 4400 => TwoRegisters => [Integer Float]
                    => None;
                X64FromF64USat = 4401 => TwoRegisters => [Integer Float]
                    => None;
                FCopySign32 = 4402 => PackedRegisters => [Float Float Float] => None;
                FCopySign64 = 4403 => PackedRegisters => [Float Float Float] => None;
                Fadd32 = 4404 => PackedRegisters => [Float Float Float] => None;
                Fsub32 = 4405 => PackedRegisters => [Float Float Float] => None;
                Fmul32 = 4407 => PackedRegisters => [Float Float Float] => None;
                Fdiv32 = 4409 => PackedRegisters => [Float Float Float] => None;
                Fmaximum32 = 4411 => PackedRegisters => [Float Float Float] => None;
                Fminimum32 = 4412 => PackedRegisters => [Float Float Float] => None;
                Ftrunc32 = 4413 => TwoRegisters => [Float Float] => None;
                Ffloor32 = 4416 => TwoRegisters => [Float Float] => None;
                Fceil32 = 4419 => TwoRegisters => [Float Float] => None;
                Fnearest32 = 4422 => TwoRegisters => [Float Float] => None;
                Fsqrt32 = 4423 => TwoRegisters => [Float Float] => None;
                Fneg32 = 4426 => TwoRegisters => [Float Float] => None;
                Fabs32 = 4428 => TwoRegisters => [Float Float] => None;
                Fadd64 = 4429 => PackedRegisters => [Float Float Float] => None;
                Fsub64 = 4430 => PackedRegisters => [Float Float Float] => None;
                Fmul64 = 4431 => PackedRegisters => [Float Float Float] => None;
                Fdiv64 = 4432 => PackedRegisters => [Float Float Float] => None;
                Fmaximum64 = 4434 => PackedRegisters => [Float Float Float] => None;
                Fminimum64 = 4435 => PackedRegisters => [Float Float Float] => None;
                Ftrunc64 = 4436 => TwoRegisters => [Float Float] => None;
                Ffloor64 = 4437 => TwoRegisters => [Float Float] => None;
                Fceil64 = 4438 => TwoRegisters => [Float Float] => None;
                Fnearest64 = 4439 => TwoRegisters => [Float Float] => None;
                Fsqrt64 = 4442 => TwoRegisters => [Float Float] => None;
                Fneg64 = 4443 => TwoRegisters => [Float Float] => None;
                Fabs64 = 4444 => TwoRegisters => [Float Float] => None;
                Vconst128 = 4445 => RegisterU128 => [Vector]
                    => Some(Unsigned);
                VLoad8x8SZ = 4476 => AddressOffsetLoad => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Zero,
                        address_bytes: 4,
                        width: Eight,
                        lane: One,
                        lane_register_bytes: 2,
                        signed: true,
                    });
                VLoad8x8UZ = 4477 => AddressOffsetLoad => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Zero,
                        address_bytes: 4,
                        width: Eight,
                        lane: One,
                        lane_register_bytes: 2,
                        signed: false,
                    });
                VLoad16x4LeSZ = 4478 => AddressOffsetLoad
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Zero,
                        address_bytes: 4,
                        width: Eight,
                        lane: Two,
                        lane_register_bytes: 4,
                        signed: true,
                    });
                VLoad16x4LeUZ = 4479 => AddressOffsetLoad
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Zero,
                        address_bytes: 4,
                        width: Eight,
                        lane: Two,
                        lane_register_bytes: 4,
                        signed: false,
                    });
                VLoad32x2LeSZ = 4480 => AddressOffsetLoad
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Zero,
                        address_bytes: 4,
                        width: Eight,
                        lane: Four,
                        lane_register_bytes: 8,
                        signed: true,
                    });
                VLoad32x2LeUZ = 4481 => AddressOffsetLoad
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Zero,
                        address_bytes: 4,
                        width: Eight,
                        lane: Four,
                        lane_register_bytes: 8,
                        signed: false,
                    });
                XExtractV8x16 = 4544 => TwoRegistersU8 => [Integer Vector]
                    => Some(Unsigned),
                    Lane { lanes: 16, bytes: 1, signed: Some(false) };
                XExtractV16x8 = 4545 => TwoRegistersU8 => [Integer Vector]
                    => Some(Unsigned),
                    Lane { lanes: 8, bytes: 2, signed: Some(false) };
                XExtractV32x4 = 4546 => TwoRegistersU8 => [Integer Vector]
                    => Some(Unsigned),
                    Lane { lanes: 4, bytes: 4, signed: None };
                XExtractV64x2 = 4547 => TwoRegistersU8 => [Integer Vector]
                    => Some(Unsigned),
                    Lane { lanes: 2, bytes: 8, signed: None };
                FExtractV32x4 = 4548 => TwoRegistersU8 => [Float Vector]
                    => Some(Unsigned),
                    Lane { lanes: 4, bytes: 4, signed: None };
                FExtractV64x2 = 4549 => TwoRegistersU8 => [Float Vector]
                    => Some(Unsigned),
                    Lane { lanes: 2, bytes: 8, signed: None };
                VInsertX8 = 4550 => ThreeRegistersU8
                    => [Vector Vector Integer]
                    => Some(Unsigned),
                    Lane { lanes: 16, bytes: 1, signed: None };
                VInsertX16 = 4551 => ThreeRegistersU8
                    => [Vector Vector Integer]
                    => Some(Unsigned),
                    Lane { lanes: 8, bytes: 2, signed: None };
                VInsertX32 = 4552 => ThreeRegistersU8
                    => [Vector Vector Integer]
                    => Some(Unsigned),
                    Lane { lanes: 4, bytes: 4, signed: None };
                VInsertX64 = 4553 => ThreeRegistersU8
                    => [Vector Vector Integer]
                    => Some(Unsigned),
                    Lane { lanes: 2, bytes: 8, signed: None };
                VInsertF32 = 4554 => ThreeRegistersU8
                    => [Vector Vector Float]
                    => Some(Unsigned),
                    Lane { lanes: 4, bytes: 4, signed: None };
                VInsertF64 = 4555 => ThreeRegistersU8
                    => [Vector Vector Float]
                    => Some(Unsigned),
                    Lane { lanes: 2, bytes: 8, signed: None };
                VShuffle = 4607 => ThreeRegistersU128 => [Vector Vector Vector]
                    => Some(Unsigned);
                Xadd128 = 4622 => SixRegisters => [Integer Integer Integer Integer Integer Integer] => None;
                Xsub128 = 4623 => SixRegisters => [Integer Integer Integer Integer Integer Integer] => None;
                Xwidemul64S = 4624 => WideMultiply => [Integer Integer Integer Integer] => None;
                Xwidemul64U = 4625 => WideMultiply => [Integer Integer Integer Integer] => None;
                AtomicLoadI8 = 4626 => AtomicLoad => [Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Load,
                        direction: Read,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicLoadI16Little = 4627 => AtomicLoad => [Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Load,
                        direction: Read,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicLoadI16Big = 4628 => AtomicLoad => [Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Load,
                        direction: Read,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicLoadI32Little = 4629 => AtomicLoad => [Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Load,
                        direction: Read,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicLoadI32Big = 4630 => AtomicLoad => [Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Load,
                        direction: Read,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicLoadI64Little = 4631 => AtomicLoad => [Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Load,
                        direction: Read,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicLoadI64Big = 4632 => AtomicLoad => [Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Load,
                        direction: Read,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicStoreI8 = 4633 => AtomicStore
                    => [_ Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Store,
                        direction: Write,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicStoreI16Little = 4634 => AtomicStore
                    => [_ Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Store,
                        direction: Write,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicStoreI16Big = 4635 => AtomicStore
                    => [_ Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Store,
                        direction: Write,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicStoreI32Little = 4636 => AtomicStore
                    => [_ Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Store,
                        direction: Write,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicStoreI32Big = 4637 => AtomicStore
                    => [_ Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Store,
                        direction: Write,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicStoreI64Little = 4638 => AtomicStore
                    => [_ Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Store,
                        direction: Write,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicStoreI64Big = 4639 => AtomicStore
                    => [_ Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Store,
                        direction: Write,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicCompareAndSwapI8 = 4640 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::CompareAndSwap,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicCompareAndSwapI16Little = 4641 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::CompareAndSwap,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicCompareAndSwapI16Big = 4642 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::CompareAndSwap,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicCompareAndSwapI32Little = 4643 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::CompareAndSwap,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicCompareAndSwapI32Big = 4644 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::CompareAndSwap,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicCompareAndSwapI64Little = 4645 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::CompareAndSwap,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicCompareAndSwapI64Big = 4646 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::CompareAndSwap,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicAddI8 = 4647 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Add,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicAddI16Little = 4648 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Add,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicAddI16Big = 4649 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Add,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicAddI32Little = 4650 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Add,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicAddI32Big = 4651 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Add,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicAddI64Little = 4652 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Add,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicAddI64Big = 4653 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Add,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicSubI8 = 4654 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Sub,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicSubI16Little = 4655 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Sub,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicSubI16Big = 4656 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Sub,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicSubI32Little = 4657 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Sub,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicSubI32Big = 4658 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Sub,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicSubI64Little = 4659 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Sub,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicSubI64Big = 4660 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Sub,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicAndI8 = 4661 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::And,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicAndI16Little = 4662 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::And,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicAndI16Big = 4663 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::And,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicAndI32Little = 4664 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::And,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicAndI32Big = 4665 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::And,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicAndI64Little = 4666 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::And,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicAndI64Big = 4667 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::And,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicNandI8 = 4668 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Nand,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicNandI16Little = 4669 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Nand,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicNandI16Big = 4670 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Nand,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicNandI32Little = 4671 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Nand,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicNandI32Big = 4672 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Nand,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicNandI64Little = 4673 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Nand,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicNandI64Big = 4674 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Nand,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicOrI8 = 4675 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Or,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicOrI16Little = 4676 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Or,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicOrI16Big = 4677 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Or,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicOrI32Little = 4678 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Or,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicOrI32Big = 4679 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Or,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicOrI64Little = 4680 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Or,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicOrI64Big = 4681 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Or,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicXorI8 = 4682 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Xor,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicXorI16Little = 4683 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Xor,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicXorI16Big = 4684 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Xor,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicXorI32Little = 4685 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Xor,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicXorI32Big = 4686 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Xor,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicXorI64Little = 4687 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Xor,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicXorI64Big = 4688 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Xor,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicExchangeI8 = 4689 => Atomic => [Integer Integer Integer] => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Exchange,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicExchangeI16Little = 4690 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Exchange,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicExchangeI16Big = 4691 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Exchange,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicExchangeI32Little = 4692 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Exchange,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicExchangeI32Big = 4693 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Exchange,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicExchangeI64Little = 4694 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Exchange,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicExchangeI64Big = 4695 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::Exchange,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicSignedMinI8 = 4696 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMin,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicSignedMinI16Little = 4697 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMin,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicSignedMinI16Big = 4698 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMin,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicSignedMinI32Little = 4699 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMin,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicSignedMinI32Big = 4700 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMin,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicSignedMinI64Little = 4701 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMin,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicSignedMinI64Big = 4702 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMin,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicSignedMaxI8 = 4703 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMax,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicSignedMaxI16Little = 4704 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMax,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicSignedMaxI16Big = 4705 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMax,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicSignedMaxI32Little = 4706 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMax,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicSignedMaxI32Big = 4707 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMax,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicSignedMaxI64Little = 4708 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMax,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicSignedMaxI64Big = 4709 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::SignedMax,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicUnsignedMinI8 = 4710 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMin,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicUnsignedMinI16Little = 4711 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMin,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicUnsignedMinI16Big = 4712 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMin,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicUnsignedMinI32Little = 4713 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMin,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicUnsignedMinI32Big = 4714 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMin,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicUnsignedMinI64Little = 4715 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMin,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicUnsignedMinI64Big = 4716 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMin,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicUnsignedMaxI8 = 4717 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMax,
                        direction: ReadModifyWrite,
                        width: One,
                        order: ByteOrder::Little,
                    });
                AtomicUnsignedMaxI16Little = 4718 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMax,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Little,
                    });
                AtomicUnsignedMaxI16Big = 4719 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMax,
                        direction: ReadModifyWrite,
                        width: Two,
                        order: ByteOrder::Big,
                    });
                AtomicUnsignedMaxI32Little = 4720 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMax,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Little,
                    });
                AtomicUnsignedMaxI32Big = 4721 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMax,
                        direction: ReadModifyWrite,
                        width: Four,
                        order: ByteOrder::Big,
                    });
                AtomicUnsignedMaxI64Little = 4722 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMax,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Little,
                    });
                AtomicUnsignedMaxI64Big = 4723 => Atomic => [Integer Integer Integer]
                    => Some(Signed)
                    => atomic(AtomicAccess {
                        operation: AtomicOperation::UnsignedMax,
                        direction: ReadModifyWrite,
                        width: Eight,
                        order: ByteOrder::Big,
                    });
                AtomicFence = 4724 => None => [] => None;
                VectorSplat8X128 = 4800 => TwoRegisters => [Vector Integer]
                    => None;
                VectorLoadX128 = 4801 => AddressOffsetLoad
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Offset,
                        address_bytes: 4,
                        width: Sixteen,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VectorStoreX128 = 4802 => AddressOffsetStore
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Write,
                        family: Offset,
                        address_bytes: 4,
                        width: Sixteen,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VectorCompareEq8X128 = 4803 => ThreeRegisters => [Vector Vector Vector]
                    => None;
                VectorAndX128 = 4804 => ThreeRegisters => [Vector Vector Vector] => None;
                VectorOrX128 = 4805 => ThreeRegisters => [Vector Vector Vector] => None;
                VectorBitmask8X128 = 4806 => TwoRegisters
                    => [Integer Vector]
                    => None;
                VectorSwizzle8X128 = 4807 => ThreeRegisters => [Vector Vector Vector]
                    => None;
                VectorShiftLeft8X128 = 4808 => ThreeRegisters
                    => [Vector Vector Integer]
                    => None;
                VectorShiftRightUnsigned8X128 = 4809 => ThreeRegisters
                    => [Vector Vector Integer]
                    => None;
                VectorShiftRightSigned8X128 = 4810 => ThreeRegisters
                    => [Vector Vector Integer]
                    => None;
                VectorShuffle8X128 = 4811 => ThreeRegistersU128 => [Vector Vector Vector]
                    => Some(Unsigned);
                VectorCompareSlt8X128 = 4812 => ThreeRegisters => [Vector Vector Vector]
                    => None;
                VectorCompareSlteq8X128 = 4813 => ThreeRegisters => [Vector Vector Vector]
                    => None;
                VectorCompareUlt8X128 = 4814 => ThreeRegisters => [Vector Vector Vector]
                    => None;
                VectorCompareUlteq8X128 = 4815 => ThreeRegisters => [Vector Vector Vector]
                    => None;
                VectorSplat8X256 = 4816 => TwoRegisters => [Vector Integer]
                    => None;
                VectorLoadX256 = 4817 => AddressOffsetLoad
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Offset,
                        address_bytes: 4,
                        width: ThirtyTwo,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VectorStoreX256 = 4818 => AddressOffsetStore
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Write,
                        family: Offset,
                        address_bytes: 4,
                        width: ThirtyTwo,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VectorCompareEq8X256 = 4819 => ThreeRegisters => [Vector Vector Vector]
                    => None;
                VectorAndX256 = 4820 => ThreeRegisters => [Vector Vector Vector] => None;
                VectorOrX256 = 4821 => ThreeRegisters => [Vector Vector Vector] => None;
                VectorBitmask8X256 = 4822 => TwoRegisters
                    => [Integer Vector]
                    => None;
                VectorSwizzle8X256 = 4823 => ThreeRegisters => [Vector Vector Vector]
                    => None;
                VectorShiftLeft8X256 = 4824 => ThreeRegisters
                    => [Vector Vector Integer]
                    => None;
                VectorShiftRightUnsigned8X256 = 4825 => ThreeRegisters
                    => [Vector Vector Integer]
                    => None;
                VectorShiftRightSigned8X256 = 4826 => ThreeRegisters
                    => [Vector Vector Integer]
                    => None;
                VectorShuffle8X256 = 4827 => ThreeRegistersU128 => [Vector Vector Vector]
                    => Some(Unsigned);
                VectorSplat8X512 = 4832 => TwoRegisters => [Vector Integer]
                    => None;
                VectorLoadX512 = 4833 => AddressOffsetLoad
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Offset,
                        address_bytes: 4,
                        width: SixtyFour,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VectorStoreX512 = 4834 => AddressOffsetStore
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Write,
                        family: Offset,
                        address_bytes: 4,
                        width: SixtyFour,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VectorCompareEq8X512 = 4835 => ThreeRegisters => [Vector Vector Vector]
                    => None;
                VectorAndX512 = 4836 => ThreeRegisters => [Vector Vector Vector] => None;
                VectorOrX512 = 4837 => ThreeRegisters => [Vector Vector Vector] => None;
                VectorBitmask8X512 = 4838 => TwoRegisters
                    => [Integer Vector]
                    => None;
                VectorSwizzle8X512 = 4839 => ThreeRegisters => [Vector Vector Vector]
                    => None;
                VectorShiftLeft8X512 = 4840 => ThreeRegisters
                    => [Vector Vector Integer]
                    => None;
                VectorShiftRightUnsigned8X512 = 4841 => ThreeRegisters
                    => [Vector Vector Integer]
                    => None;
                VectorShiftRightSigned8X512 = 4842 => ThreeRegisters
                    => [Vector Vector Integer]
                    => None;
                VectorShuffle8X512 = 4843 => ThreeRegistersU128 => [Vector Vector Vector]
                    => Some(Unsigned);
                XLoad8U32O64 = 4844 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 8, width: One,
                        signed: false, order: ByteOrder::Little });
                XLoad8S32O64 = 4845 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 8, width: One,
                        signed: true, order: ByteOrder::Little });
                XLoad16LeU32O64 = 4846 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 8, width: Two,
                        signed: false, order: ByteOrder::Little });
                XLoad16LeS32O64 = 4847 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 8, width: Two,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeO64 = 4848 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 8, width: Four,
                        signed: false, order: ByteOrder::Little });
                XLoad64LeO64 = 4849 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 8, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XStore8O64 = 4850 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Offset, address_bytes: 8, width: One,
                        signed: false, order: ByteOrder::Little });
                XStore16LeO64 = 4851 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Offset, address_bytes: 8, width: Two,
                        signed: false, order: ByteOrder::Little });
                XStore32LeO64 = 4852 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Offset, address_bytes: 8, width: Four,
                        signed: false, order: ByteOrder::Little });
                XStore64LeO64 = 4853 => AddressOffsetStore => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Offset, address_bytes: 8, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XLoad8U32G64 = 4854 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 8, width: One,
                        signed: false, order: ByteOrder::Little });
                XLoad8S32G64 = 4855 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 8, width: One,
                        signed: true, order: ByteOrder::Little });
                XLoad16LeU32G64 = 4856 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 8, width: Two,
                        signed: false, order: ByteOrder::Little });
                XLoad16LeS32G64 = 4857 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 8, width: Two,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeG64 = 4858 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 8, width: Four,
                        signed: false, order: ByteOrder::Little });
                XLoad64LeG64 = 4859 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 8, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XStore8G64 = 4860 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 8, width: One,
                        signed: false, order: ByteOrder::Little });
                XStore16LeG64 = 4861 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 8, width: Two,
                        signed: false, order: ByteOrder::Little });
                XStore32LeG64 = 4862 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 8, width: Four,
                        signed: false, order: ByteOrder::Little });
                XStore64LeG64 = 4863 => AddressGuardedStore => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Write, family: Guarded, address_bytes: 8, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XLoad32LeS64O32 = 4864 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: Four,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeS64Z = 4865 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Zero, address_bytes: 4, width: Four,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeS64G32 = 4866 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: Four,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeS64G32Bne = 4867 => AddressGuardedLoad
                    => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 4, width: Four,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeS64O64 = 4868 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 8, width: Four,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeS64G64 = 4869 => AddressGuardedLoad => [Integer Integer Integer Integer]
                    => Some(Unsigned)
                    => integer(IntegerAccess {
                        direction: Read, family: Guarded, address_bytes: 8, width: Four,
                        signed: true, order: ByteOrder::Little });
                XLoad32BeS64O32 = 4870 => AddressOffsetLoad => [Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Offset, address_bytes: 4, width: Four,
                        signed: true, order: ByteOrder::Big });
                VectorXorX128 = 4880 => ThreeRegisters => [Vector Vector Vector] => None;
                XLoad8U32X32 = 4896 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 4, width: One,
                        signed: false, order: ByteOrder::Little });
                XLoad8S32X32 = 4897 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 4, width: One,
                        signed: true, order: ByteOrder::Little });
                XLoad16LeU32X32 = 4898 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Little });
                XLoad16LeS32X32 = 4899 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 4, width: Two,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeX32 = 4900 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Little });
                XLoad64LeX32 = 4901 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XLoad32LeS64X32 = 4902 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 4, width: Four,
                        signed: true, order: ByteOrder::Little });
                XStore8X32 = 4903 => AddressIndexedStore => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Indexed, address_bytes: 4, width: One,
                        signed: false, order: ByteOrder::Little });
                XStore16LeX32 = 4904 => AddressIndexedStore => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Indexed, address_bytes: 4, width: Two,
                        signed: false, order: ByteOrder::Little });
                XStore32LeX32 = 4905 => AddressIndexedStore => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Indexed, address_bytes: 4, width: Four,
                        signed: false, order: ByteOrder::Little });
                XStore64LeX32 = 4906 => AddressIndexedStore => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Indexed, address_bytes: 4, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XLoad8U32X64 = 4907 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 8, width: One,
                        signed: false, order: ByteOrder::Little });
                XLoad8S32X64 = 4908 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 8, width: One,
                        signed: true, order: ByteOrder::Little });
                XLoad16LeU32X64 = 4909 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 8, width: Two,
                        signed: false, order: ByteOrder::Little });
                XLoad16LeS32X64 = 4910 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 8, width: Two,
                        signed: true, order: ByteOrder::Little });
                XLoad32LeX64 = 4911 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 8, width: Four,
                        signed: false, order: ByteOrder::Little });
                XLoad64LeX64 = 4912 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 8, width: Eight,
                        signed: false, order: ByteOrder::Little });
                XLoad32LeS64X64 = 4913 => AddressIndexedLoad => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Read, family: Indexed, address_bytes: 8, width: Four,
                        signed: true, order: ByteOrder::Little });
                XStore8X64 = 4914 => AddressIndexedStore => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Indexed, address_bytes: 8, width: One,
                        signed: false, order: ByteOrder::Little });
                XStore16LeX64 = 4915 => AddressIndexedStore => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Indexed, address_bytes: 8, width: Two,
                        signed: false, order: ByteOrder::Little });
                XStore32LeX64 = 4916 => AddressIndexedStore => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Indexed, address_bytes: 8, width: Four,
                        signed: false, order: ByteOrder::Little });
                XStore64LeX64 = 4917 => AddressIndexedStore => [Integer Integer Integer]
                    => Some(Signed)
                    => integer(IntegerAccess {
                        direction: Write, family: Indexed, address_bytes: 8, width: Eight,
                        signed: false, order: ByteOrder::Little });
                Xsgt32 = 4918 => PackedRegisters => [Integer Integer Integer] => None;
                Xsgteq32 = 4919 => PackedRegisters => [Integer Integer Integer] => None;
                Xugt32 = 4920 => PackedRegisters => [Integer Integer Integer] => None;
                Xugteq32 = 4921 => PackedRegisters => [Integer Integer Integer] => None;
                Xsgt64 = 4922 => PackedRegisters => [Integer Integer Integer] => None;
                Xsgteq64 = 4923 => PackedRegisters => [Integer Integer Integer] => None;
                Xugt64 = 4924 => PackedRegisters => [Integer Integer Integer] => None;
                Xugteq64 = 4925 => PackedRegisters => [Integer Integer Integer] => None;
                BrIfXsgt32 = 4926 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXsgteq32 = 4927 => TwoRegistersTarget => [Integer Integer]
                    => None;
                BrIfXugt32 = 4928 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXugteq32 = 4929 => TwoRegistersTarget => [Integer Integer]
                    => None;
                BrIfXsgt64 = 4930 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXsgteq64 = 4931 => TwoRegistersTarget => [Integer Integer]
                    => None;
                BrIfXugt64 = 4932 => TwoRegistersTarget => [Integer Integer] => None;
                BrIfXugteq64 = 4933 => TwoRegistersTarget => [Integer Integer]
                    => None;
                Fload32LeO64 = 4934 => AddressOffsetLoad
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Read, family: Offset, address_bytes: 8,
                        width: Four, order: ByteOrder::Little });
                Fload64LeO64 = 4935 => AddressOffsetLoad
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Read, family: Offset, address_bytes: 8,
                        width: Eight, order: ByteOrder::Little });
                Fstore32LeO64 = 4936 => AddressOffsetStore
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Write, family: Offset, address_bytes: 8,
                        width: Four, order: ByteOrder::Little });
                Fstore64LeO64 = 4937 => AddressOffsetStore
                    => [Float Integer]
                    => Some(Signed)
                    => float(FloatAccess {
                        direction: Write, family: Offset, address_bytes: 8,
                        width: Eight, order: ByteOrder::Little });
                VectorLoadX128O64 = 4938 => AddressOffsetLoad
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Offset,
                        address_bytes: 8,
                        width: Sixteen,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VectorStoreX128O64 = 4939 => AddressOffsetStore
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Write,
                        family: Offset,
                        address_bytes: 8,
                        width: Sixteen,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VectorLoadX256O64 = 4940 => AddressOffsetLoad
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Offset,
                        address_bytes: 8,
                        width: ThirtyTwo,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VectorStoreX256O64 = 4941 => AddressOffsetStore
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Write,
                        family: Offset,
                        address_bytes: 8,
                        width: ThirtyTwo,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VectorLoadX512O64 = 4942 => AddressOffsetLoad
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Read,
                        family: Offset,
                        address_bytes: 8,
                        width: SixtyFour,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                VectorStoreX512O64 = 4943 => AddressOffsetStore
                    => [Vector Integer]
                    => Some(Signed)
                    => vector(Packing {
                        direction: Write,
                        family: Offset,
                        address_bytes: 8,
                        width: SixtyFour,
                        lane: One,
                        lane_register_bytes: 1,
                        signed: false,
                    });
                MemoryCopy = 5120 => CountedCopy => [Integer Integer Integer] => None
                    => copies(CopyRun { extent: Counted, disjoint: true });
                MemoryMove = 5121 => CountedCopy => [Integer Integer Integer] => None
                    => copies(CopyRun { extent: Counted, disjoint: false });
                MemorySet = 5122 => CountedFill => [Integer Integer Integer] => None
                    => fills(One);
                MemoryCompare = 5123 => CountedCompare => [Integer Integer Integer Integer] => None
                    => compares();
                MemoryCopy8 = 5124 => TwoRegisters => [Integer Integer] => None
                    => copies(CopyRun { extent: Fixed(Eight), disjoint: true });
                MemoryCopy64 = 5125 => TwoRegisters => [Integer Integer] => None
                    => copies(CopyRun { extent: Fixed(SixtyFour), disjoint: true });
                DataAddress = 5136 => RegisterRelocation => [Integer] => None;
                FunctionAddress = 5137 => RegisterRelocation => [Integer] => None;
                Xlowbits32U6 = 5138 => PackedU6 => [Integer Integer] => Some(Unsigned);
                Xlowbits64U6 = 5139 => PackedU6 => [Integer Integer] => Some(Unsigned);
                XaddBrIfXneq32I32 = 5140 => SteppedTarget => [Integer]
                    => Some(Signed);
                XaddBrIfXneq64I32 = 5141 => SteppedTarget => [Integer]
                    => Some(Signed);
                Xacc32U32 = 5142 => AccumulateU32 => [Integer]
                    => Some(Unsigned);
                Xacc64U32 = 5143 => AccumulateU32 => [Integer]
                    => Some(Unsigned);
                Xand32U32 = 5144 => AccumulateU32 => [Integer]
                    => Some(Unsigned);
                Xand64U32 = 5145 => AccumulateU32 => [Integer]
                    => Some(Unsigned);
                // `EpipeRunHost` enters the official eDMA builtin
                // `wasm-direct::interface::e-pipe::run-host-raw`, which
                // `wasm-direct-core` declares in `src/builtins/epipe.rs`,
                // serves through `EPipeModule::__run_host_raw`, and starts with
                // `EDMABuilder::boot`. The sanctuary crates `wasm-direct-core`
                // and `wasm-direct-http` stay exactly as written and are the
                // sole authority for every host operation: a dedicated
                // instruction lives exactly as long as its operation stands
                // there, and an operation the sanctuary lacks was removed on
                // purpose together with every instruction, lowering and symbol
                // built on it.
                // Every backend lowers this row to the C ABI
                // `fn(*mut Return, *const u8, u64) -> WorkId`.
                EpipeRunHost = 5146 => EpipeRunHost
                    => [Integer Integer Integer Integer] => None;
                RuntimeWorkRead = 5147 => RuntimeWorkRead => [Integer]
                    => None;
                RuntimeWorkAbort = 5148 => RuntimeWorkAbort => [Integer]
                    => None;
                RuntimeWorkWake = 5149 => RuntimeWorkWake => [Integer]
                    => None;
                RuntimeWorkWakeCurrent = 5150 => RuntimeWorkWakeCurrent => []
                    => None;
                XSpill64 = 5151 => IntegerSpill => [Integer] => None;
                XRestore64 = 5152 => IntegerRestore => [Integer] => None;
                Bswap16 = 5153 => TwoRegisters => [Integer Integer] => None;
                Fexp32 = 5154 => TwoRegisters => [Float Float] => None;
                // The elementary functions of ISO C `<math.h>` and the
                // narrow float formats, one row each. Every machine answers
                // them with the one reference in `polytime-core`'s
                // `elementary` module, so all lanes agree bit for bit.
                Fexp64 = 5155 => TwoRegisters => [Float Float] => None;
                Flog32 = 5156 => TwoRegisters => [Float Float] => None;
                Flog64 = 5157 => TwoRegisters => [Float Float] => None;
                Fsin32 = 5158 => TwoRegisters => [Float Float] => None;
                Fsin64 = 5159 => TwoRegisters => [Float Float] => None;
                Fcos32 = 5160 => TwoRegisters => [Float Float] => None;
                Fcos64 = 5161 => TwoRegisters => [Float Float] => None;
                Ftanh32 = 5162 => TwoRegisters => [Float Float] => None;
                Ftanh64 = 5163 => TwoRegisters => [Float Float] => None;
                Ferf32 = 5164 => TwoRegisters => [Float Float] => None;
                Ferf64 = 5165 => TwoRegisters => [Float Float] => None;
                Fround32 = 5166 => TwoRegisters => [Float Float] => None;
                Fround64 = 5167 => TwoRegisters => [Float Float] => None;
                Fpow32 = 5168 => ThreeRegisters => [Float Float Float] => None;
                Fpow64 = 5169 => ThreeRegisters => [Float Float Float] => None;
                F32FromF16 = 5170 => TwoRegisters => [Float Integer] => None;
                F16FromF32 = 5171 => TwoRegisters => [Integer Float] => None;
                F32FromBf16 = 5172 => TwoRegisters => [Float Integer] => None;
                Bf16FromF32 = 5173 => TwoRegisters => [Integer Float] => None;
                F32FromF8E4m3 = 5174 => TwoRegisters => [Float Integer] => None;
                F8E4m3FromF32 = 5175 => TwoRegisters => [Integer Float] => None;
                F32FromF8E5m2 = 5176 => TwoRegisters => [Float Integer] => None;
                F8E5m2FromF32 = 5177 => TwoRegisters => [Integer Float] => None;
                // The common operations, one row each. The register holds the
                // guest address of the row's descriptor and the record is the
                // portable body the guest called, so a row executes what
                // `Call1 descriptor, record` executes and states by its tag
                // which operator that body computes. `crate::operator` holds
                // the descriptor layout, the encodings and the op codes.
                Gemm = 5184 => OneRegisterRecord => [Integer] => None
                    => described();
                GemmGrouped = 5185 => OneRegisterRecord => [Integer] => None
                    => described();
                Convolve = 5186 => OneRegisterRecord => [Integer] => None
                    => described();
                Pool = 5187 => OneRegisterRecord => [Integer] => None
                    => described();
                MapUnary = 5188 => OneRegisterRecord => [Integer] => None
                    => described();
                MapBinary = 5189 => OneRegisterRecord => [Integer] => None
                    => described();
                Select = 5190 => OneRegisterRecord => [Integer] => None
                    => described();
                Gated = 5191 => OneRegisterRecord => [Integer] => None
                    => described();
                Normalize = 5192 => OneRegisterRecord => [Integer] => None
                    => described();
                Softmax = 5193 => OneRegisterRecord => [Integer] => None
                    => described();
                Reduce = 5194 => OneRegisterRecord => [Integer] => None
                    => described();
                TopK = 5195 => OneRegisterRecord => [Integer] => None
                    => described();
                Scan = 5196 => OneRegisterRecord => [Integer] => None
                    => described();
                Rotate = 5197 => OneRegisterRecord => [Integer] => None
                    => described();
                Gather = 5198 => OneRegisterRecord => [Integer] => None
                    => described();
                Scatter = 5199 => OneRegisterRecord => [Integer] => None
                    => described();
                Convert = 5200 => OneRegisterRecord => [Integer] => None
                    => described();
                Fill = 5201 => OneRegisterRecord => [Integer] => None
                    => described();
                Attend = 5202 => OneRegisterRecord => [Integer] => None
                    => described();
                MapTernary = 5203 => OneRegisterRecord => [Integer] => None
                    => described();
                Quantize = 5204 => OneRegisterRecord => [Integer] => None
                    => described();
                Compact = 5205 => OneRegisterRecord => [Integer] => None
                    => described();
                PacketDataLoad8Abs = 5376 => PacketAbsolute
                    => [Integer Integer] => Some(Signed);
                PacketDataLoad16BeAbs = 5377 => PacketAbsolute
                    => [Integer Integer] => Some(Signed);
                PacketDataLoad32BeAbs = 5378 => PacketAbsolute
                    => [Integer Integer] => Some(Signed);
                PacketDataLoad8Ind = 5379 => PacketIndirect
                    => [Integer Integer Integer] => None;
                PacketDataLoad16BeInd = 5380 => PacketIndirect
                    => [Integer Integer Integer] => None;
                PacketDataLoad32BeInd = 5381 => PacketIndirect
                    => [Integer Integer Integer] => None;
                PacketMacLoad8Abs = 5382 => PacketAbsolute
                    => [Integer Integer] => Some(Signed);
                PacketMacLoad16BeAbs = 5383 => PacketAbsolute
                    => [Integer Integer] => Some(Signed);
                PacketMacLoad32BeAbs = 5384 => PacketAbsolute
                    => [Integer Integer] => Some(Signed);
                PacketMacLoad8Ind = 5385 => PacketIndirect
                    => [Integer Integer Integer] => None;
                PacketMacLoad16BeInd = 5386 => PacketIndirect
                    => [Integer Integer Integer] => None;
                PacketMacLoad32BeInd = 5387 => PacketIndirect
                    => [Integer Integer Integer] => None;
                PacketNetworkLoad8Abs = 5388 => PacketAbsolute
                    => [Integer Integer] => Some(Signed);
                PacketNetworkLoad16BeAbs = 5389 => PacketAbsolute
                    => [Integer Integer] => Some(Signed);
                PacketNetworkLoad32BeAbs = 5390 => PacketAbsolute
                    => [Integer Integer] => Some(Signed);
                PacketNetworkLoad8Ind = 5391 => PacketIndirect
                    => [Integer Integer Integer] => None;
                PacketNetworkLoad16BeInd = 5392 => PacketIndirect
                    => [Integer Integer Integer] => None;
                PacketNetworkLoad32BeInd = 5393 => PacketIndirect
                    => [Integer Integer Integer] => None;
                PacketDataStart = 5394 => PacketBoundary
                    => [Integer Integer] => None;
                PacketDataEnd = 5395 => PacketBoundary
                    => [Integer Integer] => None;
                PacketDataRange = 5396 => PacketRange
                    => [Integer Integer Integer] => Some(Unsigned);
        }
    },
}

opcode_registry!(define_opcodes);
