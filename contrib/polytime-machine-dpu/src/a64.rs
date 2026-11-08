//! The A64 instructions the machine writes: their operands, the place each
//! transfer reaches, and the word of each instruction.

use ::polytime_core::ir::{Bytes, Type};
use ::wasm_direct_core::primitive::{SplitPrimitive, U64Primitive};

/// One A64 instruction, its operands in the order of its assembly, a type
/// naming the width of its registers. Register 31 names the zero register as
/// an operand, and the stack pointer as the base of an access and as an
/// operand of `Imm` under `Alu::Add` and `Alu::Sub`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// `MOVZ Xd, #imm, LSL #16·hw`.
    Movz(u8, u16, u8),
    /// `MOVK Xd, #imm, LSL #16·hw`.
    Movk(u8, u16, u8),
    /// The operation `Rd, Rn, #imm` of `Alu::Add`, `Adds`, `Sub` or `Subs`,
    /// `imm` below 2^12 or a multiple of 2^12 below 2^24.
    Imm(Alu, Type, u8, u8, u32),
    /// The operation `Rd, Rn, Rm`.
    Alu(Alu, Type, u8, u8, u8),
    /// `MADD Rd, Rn, Rm, Ra`: `Ra + Rn · Rm`.
    Madd(Type, u8, u8, u8, u8),
    /// `MSUB Rd, Rn, Rm, Ra`: `Ra - Rn · Rm`.
    Msub(Type, u8, u8, u8, u8),
    /// `CLZ Rd, Rn`.
    Clz(Type, u8, u8),
    /// `RBIT Rd, Rn`.
    Rbit(Type, u8, u8),
    /// `SBFM Rd, Rn, #0, #(bits - 1)`: the low `bits` bits of `Rn` widened
    /// with their sign.
    Sbfm(Type, u8, u8, u8),
    /// `CSEL Rd, Rn, Rm, cond`.
    Csel(Type, u8, u8, u8, u8),
    /// `CSINC Rd, Rn, Rm, cond`.
    Csinc(Type, u8, u8, u8, u8),
    /// `B`.
    B(Target),
    /// `BL`.
    Bl(Target),
    /// `B.cond`.
    Bcond(u8, Target),
    /// `CBZ Rt`.
    Cbz(Type, u8, Target),
    /// `CBNZ Rt`.
    Cbnz(Type, u8, Target),
    /// `BLR Xn`.
    Blr(u8),
    /// `RET`.
    Ret,
    /// `BRK #imm`.
    Brk(u16),
    /// `ADR Xd`.
    Adr(u8, Target),
    /// `LDR Rt, [Xn, offset]` of the kind.
    Ldr(Kind, u8, u8, Offset),
    /// `STR Rt, [Xn, offset]` of the kind.
    Str(Kind, u8, u8, Offset),
    /// `LDAR Rt, [Xn]`.
    Ldar(Bytes, u8, u8),
    /// `STLR Rt, [Xn]`.
    Stlr(Bytes, u8, u8),
    /// The update `Rs, Rt, [Xn]` of the acquire and release form: `Rt` takes
    /// the value memory holds, and memory takes its update by `Rs`.
    Atomic(Update, Bytes, u8, u8, u8),
    /// `CASAL Rs, Rt, [Xn]`: memory takes `Rt` where it holds `Rs`, and `Rs`
    /// takes the value memory holds.
    Cas(Bytes, u8, u8, u8),
    /// `DMB ISH`.
    Dmb,
    /// The float operation `Rd, Rn, Rm`.
    Fp2(Fp2, Type, u8, u8, u8),
    /// The float operation `Rd, Rn`; `Fp1::Fcvt` reads the width of the type
    /// and writes the other width.
    Fp1(Fp1, Type, u8, u8),
    /// `FCMP Rn, Rm`.
    Fcmp(Type, u8, u8),
    /// `FMOV Rd, Rn` between a general and a float register, the type naming
    /// `Rd`.
    Fmov(Type, u8, u8),
    /// The conversion `Rd, Rn` between an integer and a float, the types
    /// naming `Rd` and `Rn`.
    Cvt(Cvt, Type, Type, u8, u8),
    /// `CNT Vd.8B, Vn.8B`.
    Cnt(u8, u8),
    /// `ADDV Bd, Vn.8B`.
    Addv(u8, u8),
}

/// The place a transfer reaches: a label of its function, the entry of a
/// record, the table of a signature, the trap, or a word of the linked image.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Label(u32),
    Record(u32),
    Table(usize),
    Trap,
    At(usize),
}

/// The register and the bytes of an access: a general register over 1, 2, 4
/// or 8 bytes, a narrow read widened with its sign into 32 or 64 bits, or a
/// float register of 32 or 64 bits.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    B,
    H,
    W,
    X,
    SbW,
    ShW,
    SbX,
    ShX,
    SwX,
    S,
    D,
}

/// The offset of an access from its base: a count of access widths, or a
/// register, scaled by the access width where the flag holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Offset {
    Imm(u16),
    Reg(u8, bool),
}

/// The operation of two general registers, each following the A64
/// instruction of its name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Alu {
    Add,
    Adds,
    Sub,
    Subs,
    And,
    Bic,
    Orr,
    Orn,
    Eor,
    Udiv,
    Sdiv,
    Lslv,
    Lsrv,
    Asrv,
    Rorv,
}

/// The update of an atomic access: `LDADDAL`, `LDCLRAL`, `LDEORAL`,
/// `LDSETAL` and `SWPAL`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Update {
    Add,
    Clr,
    Eor,
    Set,
    Swp,
}

/// The float operation of two registers, each following the A64 instruction
/// `F<name>`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fp2 {
    Mul,
    Div,
    Add,
    Sub,
    Max,
    Min,
}

/// The float operation of one register, each following the A64 instruction
/// `F<name>`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fp1 {
    Abs,
    Neg,
    Sqrt,
    Fcvt,
    Frintn,
    Frintp,
    Frintm,
    Frintz,
}

/// The conversion between an integer and a float, each following the A64
/// instruction of its name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Cvt {
    Scvtf,
    Ucvtf,
    Fcvtzs,
    Fcvtzu,
}

impl Op {
    /// Answers the place the instruction reaches, for a transfer and `ADR`.
    pub(crate) const fn target(&mut self) -> Option<&mut Target> {
        match self {
            Self::B(to)
            | Self::Bl(to)
            | Self::Bcond(_, to)
            | Self::Cbz(_, _, to)
            | Self::Cbnz(_, _, to)
            | Self::Adr(_, to) => Some(to),
            _ => None,
        }
    }

    /// Answers the word of the instruction at the word `at` of the image.
    pub(crate) fn word(self, at: usize) -> u32 {
        let r = |register: u8| u32::from(register);
        let three = |rd, rn, rm| r(rm) << 16 | r(rn) << 5 | r(rd);
        // the size bit of a general register and the type bit of a float one
        let wide = |ty: Type| u32::from(ty.bytes() == Bytes::Eight);
        let (sf, ft) = (|ty| wide(ty) << 31, |ty| wide(ty) << 22);
        // the words from `at` to the place, in two's complement
        let delta = |to: Target| match to {
            Target::At(word) => word.wrapping_sub(at).to_u64().low_half(),
            _ => 0,
        };
        let near = |to| (delta(to) & 0x7_ffff) << 5;
        let size = |bytes: Bytes| bytes.count().trailing_zeros() << 30;
        match self {
            Self::Movz(rd, imm, hw) => {
                0xd280_0000 | u32::from(hw) << 21 | u32::from(imm) << 5 | r(rd)
            }
            Self::Movk(rd, imm, hw) => {
                0xf280_0000 | u32::from(hw) << 21 | u32::from(imm) << 5 | r(rd)
            }
            Self::Imm(op, ty, rd, rn, imm) => {
                let (high, imm) = match imm {
                    0..0x1000 => (0, imm),
                    _ => (1 << 22, imm >> 12),
                };
                let op = op.base() & 0x6000_0000 | 0x1100_0000;
                sf(ty) | op | high | imm << 10 | r(rn) << 5 | r(rd)
            }
            Self::Alu(op, ty, rd, rn, rm) => {
                sf(ty) | op.base() | three(rd, rn, rm)
            }
            Self::Madd(ty, rd, rn, rm, ra) => {
                sf(ty) | 0x1b00_0000 | r(ra) << 10 | three(rd, rn, rm)
            }
            Self::Msub(ty, rd, rn, rm, ra) => {
                sf(ty) | 0x1b00_8000 | r(ra) << 10 | three(rd, rn, rm)
            }
            Self::Clz(ty, rd, rn) => sf(ty) | 0x5ac0_1000 | three(rd, rn, 0),
            Self::Rbit(ty, rd, rn) => sf(ty) | 0x5ac0_0000 | three(rd, rn, 0),
            Self::Sbfm(ty, rd, rn, bits) => {
                let imms = (u32::from(bits) - 1) << 10;
                sf(ty) | ft(ty) | 0x1300_0000 | imms | three(rd, rn, 0)
            }
            Self::Csel(ty, rd, rn, rm, cond) => {
                sf(ty) | 0x1a80_0000 | u32::from(cond) << 12 | three(rd, rn, rm)
            }
            Self::Csinc(ty, rd, rn, rm, cond) => {
                sf(ty) | 0x1a80_0400 | u32::from(cond) << 12 | three(rd, rn, rm)
            }
            Self::B(to) => 0x1400_0000 | delta(to) & 0x3ff_ffff,
            Self::Bl(to) => 0x9400_0000 | delta(to) & 0x3ff_ffff,
            Self::Bcond(cond, to) => 0x5400_0000 | near(to) | u32::from(cond),
            Self::Cbz(ty, rt, to) => sf(ty) | 0x3400_0000 | near(to) | r(rt),
            Self::Cbnz(ty, rt, to) => sf(ty) | 0x3500_0000 | near(to) | r(rt),
            Self::Blr(rn) => 0xd63f_0000 | r(rn) << 5,
            Self::Ret => 0xd65f_03c0,
            Self::Brk(imm) => 0xd420_0000 | u32::from(imm) << 5,
            Self::Adr(rd, to) => 0x1000_0000 | near(to) | r(rd),
            Self::Ldr(kind, rt, rn, offset) => {
                kind.word(kind.opc(), rt, rn, offset)
            }
            Self::Str(kind, rt, rn, offset) => kind.word(0, rt, rn, offset),
            Self::Ldar(bytes, rt, rn) => {
                size(bytes) | 0x08df_fc00 | three(rt, rn, 0)
            }
            Self::Stlr(bytes, rt, rn) => {
                size(bytes) | 0x089f_fc00 | three(rt, rn, 0)
            }
            Self::Atomic(op, bytes, rs, rt, rn) => {
                size(bytes) | 0x38e0_0000 | op.code() << 12 | three(rt, rn, rs)
            }
            Self::Cas(bytes, rs, rt, rn) => {
                size(bytes) | 0x08e0_fc00 | three(rt, rn, rs)
            }
            Self::Dmb => 0xd503_3bbf,
            Self::Fp2(op, ty, rd, rn, rm) => {
                0x1e20_0800 | ft(ty) | op.code() << 12 | three(rd, rn, rm)
            }
            Self::Fp1(op, ty, rd, rn) => {
                // `FCVT` names the width it writes
                let code = match op {
                    Fp1::Abs => 1,
                    Fp1::Neg => 2,
                    Fp1::Sqrt => 3,
                    Fp1::Fcvt => 5 - wide(ty),
                    Fp1::Frintn => 8,
                    Fp1::Frintp => 9,
                    Fp1::Frintm => 10,
                    Fp1::Frintz => 11,
                };
                0x1e20_4000 | ft(ty) | code << 15 | three(rd, rn, 0)
            }
            Self::Fcmp(ty, rn, rm) => 0x1e20_2000 | ft(ty) | three(0, rn, rm),
            Self::Fmov(ty, rd, rn) => {
                // the type of a float target moves a general register in
                let into = u32::from(ty.float()) << 16;
                sf(ty) | ft(ty) | 0x1e26_0000 | into | three(rd, rn, 0)
            }
            Self::Cvt(op, to, from, rd, rn) => {
                let (int, float) =
                    if to.float() { (from, to) } else { (to, from) };
                sf(int) | ft(float) | op.base() | three(rd, rn, 0)
            }
            Self::Cnt(rd, rn) => 0x0e20_5800 | three(rd, rn, 0),
            Self::Addv(rd, rn) => 0x0e31_b800 | three(rd, rn, 0),
        }
    }
}

impl Kind {
    /// Answers the kind of a whole value of `ty`.
    pub(crate) const fn of(ty: Type) -> Self {
        match ty {
            Type::I32 => Self::W,
            Type::I64 => Self::X,
            Type::F32 => Self::S,
            Type::F64 => Self::D,
        }
    }

    /// Answers the bytes one access moves.
    pub(crate) const fn bytes(self) -> u64 {
        match self {
            Self::B | Self::SbW | Self::SbX => 1,
            Self::H | Self::ShW | Self::ShX => 2,
            Self::W | Self::SwX | Self::S => 4,
            Self::X | Self::D => 8,
        }
    }

    /// Answers `true` for the float registers.
    pub(crate) const fn float(self) -> bool {
        matches!(self, Self::S | Self::D)
    }

    /// Answers the `opc` field of a read: 2 for a read widened with its sign
    /// into 64 bits, 3 into 32 bits, and 1 elsewhere.
    pub(crate) const fn opc(self) -> u32 {
        match self {
            Self::SbX | Self::ShX | Self::SwX => 2,
            Self::SbW | Self::ShW => 3,
            _ => 1,
        }
    }

    /// Answers the word of an access of the kind with the `opc` field `opc`.
    fn word(self, opc: u32, rt: u8, rn: u8, offset: Offset) -> u32 {
        let offset = match offset {
            Offset::Imm(index) => 0x0100_0000 | u32::from(index) << 10,
            Offset::Reg(rm, scaled) => {
                0x0020_6800 | u32::from(rm) << 16 | u32::from(scaled) << 12
            }
        };
        let float = u32::from(self.float()) << 26;
        let size = self.bytes().trailing_zeros() << 30;
        size | 0x3800_0000
            | float
            | opc << 22
            | offset
            | u32::from(rn) << 5
            | u32::from(rt)
    }
}

impl Alu {
    /// Answers the word of the operation over 32 bits with zero registers.
    const fn base(self) -> u32 {
        match self {
            Self::Add => 0x0b00_0000,
            Self::Adds => 0x2b00_0000,
            Self::Sub => 0x4b00_0000,
            Self::Subs => 0x6b00_0000,
            Self::And => 0x0a00_0000,
            Self::Bic => 0x0a20_0000,
            Self::Orr => 0x2a00_0000,
            Self::Orn => 0x2a20_0000,
            Self::Eor => 0x4a00_0000,
            Self::Udiv => 0x1ac0_0800,
            Self::Sdiv => 0x1ac0_0c00,
            Self::Lslv => 0x1ac0_2000,
            Self::Lsrv => 0x1ac0_2400,
            Self::Asrv => 0x1ac0_2800,
            Self::Rorv => 0x1ac0_2c00,
        }
    }
}

impl Update {
    /// Answers the `o3` bit and the `opc` field of the update.
    const fn code(self) -> u32 {
        match self {
            Self::Add => 0,
            Self::Clr => 1,
            Self::Eor => 2,
            Self::Set => 3,
            Self::Swp => 8,
        }
    }
}

impl Fp2 {
    /// Answers the `opcode` field of the operation.
    const fn code(self) -> u32 {
        match self {
            Self::Mul => 0,
            Self::Div => 1,
            Self::Add => 2,
            Self::Sub => 3,
            Self::Max => 4,
            Self::Min => 5,
        }
    }
}

impl Cvt {
    /// Answers the word of the conversion between 32-bit values with zero
    /// registers.
    const fn base(self) -> u32 {
        match self {
            Self::Scvtf => 0x1e22_0000,
            Self::Ucvtf => 0x1e23_0000,
            Self::Fcvtzs => 0x1e38_0000,
            Self::Fcvtzu => 0x1e39_0000,
        }
    }
}
