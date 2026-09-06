//! A reference reading of PolyASM, so a test can say what a lowering means.
//!
//! Nothing in the pipeline below this frontend is finished, so a test that only
//! asserted on the shape of the steps would be asserting that the frontend
//! agrees with itself. This interpreter is the second opinion: it reads one
//! `impl Program` through the trait (`record`, `steps`, `step`, `table` and
//! `constants`, and nothing else), and runs it. A C function and its lowering
//! can then be checked against the same arithmetic, which is the only claim
//! about a translation worth making.
//!
//! It is a test fixture and lives in `tests/`. It is deliberately not an
//! implementation of the whole ISA: it knows exactly the instructions this
//! frontend emits, and refuses anything else by name, so a lowering that
//! starts emitting something new fails here rather than passing quietly.

#![expect(
    dead_code,
    reason = "one shared fixture, compiled into each test binary, which \
              uses the part of it that its own subject needs; `expect` so a \
              fixture nothing reads any more is answered by the compiler \
              instead of staying hidden behind the same attribute"
)]

use ::polyasm_format::{
    ir::{Program, Site},
    operands::OpCode,
    register::Register,
};
use ::polytime_frontend_c::{CFrontend, CxxFrontend, Frontend, Options};
use ::wasm_direct_core::primitive::{
    FloatPrimitive, Primitive, ShortPrimitive, SignedPrimitive,
    UnsignedPrimitive,
};

/// The registers one run carries.

/// The low bytes of a wider value, at the width one step names.
///
/// A PolyASM extension step reads the low half of a register and widens it
/// again, signed or unsigned by opcode, so the narrowing is what the step
/// means. Each width says which bytes it keeps, so a reader sees the
/// discard the opcode asked for.
trait Narrowed: Sized {
    /// Answers the low bytes of `value` at this width.
    fn narrowed(value: u64) -> Self;
}

impl Narrowed for u8 {
    #[inline]
    fn narrowed(value: u64) -> Self {
        let [b0, ..] = value.to_le_bytes();
        Self::from_le_bytes([b0])
    }
}

impl Narrowed for u16 {
    #[inline]
    fn narrowed(value: u64) -> Self {
        let [b0, b1, ..] = value.to_le_bytes();
        Self::from_le_bytes([b0, b1])
    }
}

impl Narrowed for u32 {
    #[inline]
    fn narrowed(value: u64) -> Self {
        let [b0, b1, b2, b3, ..] = value.to_le_bytes();
        Self::from_le_bytes([b0, b1, b2, b3])
    }
}

impl Narrowed for i8 {
    #[inline]
    fn narrowed(value: u64) -> Self {
        let [b0, ..] = value.to_le_bytes();
        Self::from_le_bytes([b0])
    }
}

impl Narrowed for i16 {
    #[inline]
    fn narrowed(value: u64) -> Self {
        let [b0, b1, ..] = value.to_le_bytes();
        Self::from_le_bytes([b0, b1])
    }
}

impl Narrowed for i32 {
    #[inline]
    fn narrowed(value: u64) -> Self {
        let [b0, b1, b2, b3, ..] = value.to_le_bytes();
        Self::from_le_bytes([b0, b1, b2, b3])
    }
}

/// A floating value read as an integer, truncated toward zero and clamped.
///
/// C leaves a conversion undefined when the value falls outside the
/// destination's range, and PolyASM closes that hole rather than inheriting
/// it: the fraction is dropped toward zero, a value above the widest integer
/// answers that integer, a value below the narrowest answers that one, and a
/// NaN answers zero. The name carries the out-of-range answer, so a reader
/// sees which rule a step follows without recalling it.
trait ClampedFromFloat: Sized {
    /// Answers `value` truncated toward zero and clamped to this type.
    fn clamped_from_f64(value: f64) -> Self;

    /// Answers `value` truncated toward zero and clamped to this type.
    fn clamped_from_f32(value: f32) -> Self;
}

impl ClampedFromFloat for i64 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "PolyASM truncates toward zero and clamps at the ends, \
                  which is what this conversion is defined to answer"
    )]
    #[inline]
    fn clamped_from_f64(value: f64) -> Self {
        value as Self
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "PolyASM truncates toward zero and clamps at the ends, \
                  which is what this conversion is defined to answer"
    )]
    #[inline]
    fn clamped_from_f32(value: f32) -> Self {
        value as Self
    }
}

impl ClampedFromFloat for u64 {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "PolyASM truncates toward zero and clamps at the ends, so a \
                  negative value answers zero rather than wrapping"
    )]
    #[inline]
    fn clamped_from_f64(value: f64) -> Self {
        value as Self
    }

    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "PolyASM truncates toward zero and clamps at the ends, so a \
                  negative value answers zero rather than wrapping"
    )]
    #[inline]
    fn clamped_from_f32(value: f32) -> Self {
        value as Self
    }
}

/// One double rounded to the single it is stored as.
///
/// A `double` that reaches a `float` holds the value rounded to `float`, so
/// the narrowing is the language's and this harness only performs it. It is
/// isolated in one named function so the one place this file rounds a
/// floating value reads as rounding.
///
/// [`Primitive::to_f32_rounded`] is the spelling, not a cast. It names the
/// rounding in the call, which a cast leaves for the reader to know, and it is
/// already what the two register moves below reach for, so a cast here would
/// have been a second spelling of one conversion.
#[inline]
fn narrowed_to_single(value: f64) -> f32 {
    value.to_f32_rounded()
}

pub const REGISTERS: usize = 32;

/// How many bytes of guest memory one run is given.
pub const MEMORY: u64 = 1 << 20;

/// Where the stack pointer starts.
pub const STACK: u64 = MEMORY - 4096;

/// The register the stack pointer is.
///
/// Read off the format and never written again. Which register carries the
/// stack pointer is a statement of the calling convention, and a fixture
/// carrying its own copy would agree with itself while the lowering it is
/// the second opinion for read something else.
pub use ::polyasm_format::executable::STACK_POINTER;

/// One run of a program.
pub struct Machine<'a, P: Program + ?Sized> {
    program: &'a P,
    /// The integer bank.
    pub x: [u64; REGISTERS],
    /// The floating bank, held as bit patterns.
    pub f: [u64; REGISTERS],
    /// The guest's linear memory.
    pub memory: Vec<u8>,
    saved: Vec<(u32, [u64; REGISTERS])>,
    /// How many steps the run has taken.
    pub taken: u64,
    /// The most steps a run may take before it is called a loop.
    pub budget: u64,
}

impl<'a, P: Program + ?Sized> Machine<'a, P> {
    /// Opens a run over one program, with its constants placed.
    pub fn new(program: &'a P, constants_base: u64) -> Self {
        let mut memory = vec![0_u8; MEMORY.to_usize()];
        let constants = program.constants();
        let at = constants_base.to_usize();
        assert!(
            at + constants.len() < MEMORY.to_usize(),
            "the constants do not fit"
        );
        memory[at..at + constants.len()].copy_from_slice(constants);
        let mut x = [0_u64; REGISTERS];
        x[register_index(STACK_POINTER)] = STACK;
        Self {
            program,
            x,
            f: [0; REGISTERS],
            memory,
            saved: Vec::new(),
            taken: 0,
            budget: 100_000_000,
        }
    }

    /// Runs one record with the given integer arguments and answers `x0`.
    pub fn enter(&mut self, record: u32, arguments: &[u64]) -> u64 {
        for (index, argument) in arguments.iter().enumerate() {
            self.x[index] = *argument;
        }
        self.run(record);
        self.x[0]
    }

    fn read(&self, at: u64, width: usize) -> u64 {
        let at = at.to_usize();
        let mut carried = [0_u8; 8];
        carried[..width].copy_from_slice(&self.memory[at..at + width]);
        u64::from_le_bytes(carried)
    }

    fn write(&mut self, at: u64, width: usize, value: u64) {
        let at = at.to_usize();
        let carried = value.to_le_bytes();
        self.memory[at..at + width].copy_from_slice(&carried[..width]);
    }

    #[expect(clippy::too_many_lines, reason = "one arm per opcode")]
    fn run(&mut self, record: u32) {
        let steps = self.program.length(record);
        let mut index = 0_u32;
        while index < steps {
            self.taken += 1;
            assert!(self.taken < self.budget, "the run did not terminate");
            let opcode = self
                .program
                .at(Site { record, index })
                .expect("a step inside the record");
            let mut next = index + 1;
            match opcode {
                OpCode::Nop(_) => {}
                OpCode::Ret(_) => return,
                OpCode::Jump(operands) => next = operands.target,
                OpCode::BrIf(operands) => {
                    let condition = register_index(operands.condition.register);
                    if self.x[condition] != 0 {
                        next = operands.target;
                    }
                }
                OpCode::BrIfNot(operands) => {
                    let condition = register_index(operands.condition.register);
                    if self.x[condition] == 0 {
                        next = operands.target;
                    }
                }
                OpCode::BrIfXeq64(operands) => {
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    if self.x[lhs] == self.x[rhs] {
                        next = operands.target;
                    }
                }
                OpCode::BrIfXeq64I32(operands) => {
                    let lhs = register_index(operands.lhs.register);
                    if self.x[lhs].to_signed()
                        == i64::from(operands.rhs.to_signed())
                    {
                        next = operands.target;
                    }
                }
                OpCode::BrIfXugteq64U32(operands) => {
                    let lhs = register_index(operands.lhs.register);
                    if self.x[lhs] >= u64::from(operands.rhs) {
                        next = operands.target;
                    }
                }
                OpCode::BrTable32(operands) => {
                    let selected = register_index(operands.index.register);
                    let slot = self.x[selected].to_usize();
                    if let Some(Some(arm)) = operands.arms.get(slot) {
                        next = *arm;
                    }
                }
                OpCode::Xmov(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = self.x[from];
                }
                OpCode::Fmov(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.f[into] = self.f[from];
                }
                OpCode::Xzero(operands) => {
                    self.x[register_index(operands.into.register)] = 0;
                }
                OpCode::Xone(operands) => {
                    self.x[register_index(operands.into.register)] = 1;
                }
                OpCode::Xconst8(operands) => {
                    self.x[register_index(operands.into.register)] =
                        i64::from(operands.immediate).to_unsigned();
                }
                OpCode::Xconst16(operands) => {
                    self.x[register_index(operands.into.register)] =
                        i64::from(operands.immediate).to_unsigned();
                }
                OpCode::Xconst32(operands) => {
                    self.x[register_index(operands.into.register)] =
                        i64::from(operands.immediate).to_unsigned();
                }
                OpCode::Xconst64(operands) => {
                    self.x[register_index(operands.into.register)] =
                        operands.immediate.to_unsigned();
                }
                OpCode::FConst32(operands) => {
                    self.f[register_index(operands.into.register)] =
                        u64::from(operands.value);
                }
                OpCode::FConst64(operands) => {
                    self.f[register_index(operands.into.register)] =
                        operands.immediate.to_unsigned();
                }
                OpCode::Xadd64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs].wrapping_add(self.x[rhs]);
                }
                OpCode::Xsub64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs].wrapping_sub(self.x[rhs]);
                }
                OpCode::XMul64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs].wrapping_mul(self.x[rhs]);
                }
                OpCode::Xadd64U8(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = self.x[from]
                        .wrapping_add(u64::from(operands.immediate));
                }
                OpCode::Xadd64U32(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = self.x[from]
                        .wrapping_add(u64::from(operands.immediate));
                }
                OpCode::Xsub64U8(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = self.x[from]
                        .wrapping_sub(u64::from(operands.immediate));
                }
                OpCode::Xsub64U32(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = self.x[from]
                        .wrapping_sub(u64::from(operands.immediate));
                }
                OpCode::Xmul64S32(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = self.x[from].wrapping_mul(
                        i64::from(operands.immediate.to_signed()).to_unsigned(),
                    );
                }
                OpCode::XDiv64S(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs]
                        .to_signed()
                        .wrapping_div(self.x[rhs].to_signed())
                        .to_unsigned();
                }
                OpCode::XDiv64U(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs] / self.x[rhs];
                }
                OpCode::XRem64S(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs]
                        .to_signed()
                        .wrapping_rem(self.x[rhs].to_signed())
                        .to_unsigned();
                }
                OpCode::XRem64U(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs] % self.x[rhs];
                }
                OpCode::Xshl64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs] << (self.x[rhs] & 63);
                }
                OpCode::Xshr64U(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs] >> (self.x[rhs] & 63);
                }
                OpCode::Xshr64S(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = (self.x[lhs].to_signed()
                        >> (self.x[rhs] & 63))
                        .to_unsigned();
                }
                OpCode::Xshl64U6(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = self.x[from] << (operands.by & 63);
                }
                OpCode::Xshr64UU6(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = self.x[from] >> (operands.by & 63);
                }
                OpCode::Xshr64SU6(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = (self.x[from].to_signed()
                        >> (operands.by & 63))
                        .to_unsigned();
                }
                OpCode::XBand64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs] & self.x[rhs];
                }
                OpCode::XBor64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs] | self.x[rhs];
                }
                OpCode::XBxor64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = self.x[lhs] ^ self.x[rhs];
                }
                OpCode::XBnot64(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = !self.x[from];
                }
                OpCode::Xneg64(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] =
                        self.x[from].to_signed().wrapping_neg().to_unsigned();
                }
                OpCode::Xeq64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = u64::from(self.x[lhs] == self.x[rhs]);
                }
                OpCode::Xneq64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = u64::from(self.x[lhs] != self.x[rhs]);
                }
                OpCode::Xslt64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = u64::from(
                        self.x[lhs].to_signed() < self.x[rhs].to_signed(),
                    );
                }
                OpCode::Xslteq64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = u64::from(
                        self.x[lhs].to_signed() <= self.x[rhs].to_signed(),
                    );
                }
                OpCode::Xult64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = u64::from(self.x[lhs] < self.x[rhs]);
                }
                OpCode::Xulteq64(operands) => {
                    let into = register_index(operands.into.register);
                    let lhs = register_index(operands.lhs.register);
                    let rhs = register_index(operands.rhs.register);
                    self.x[into] = u64::from(self.x[lhs] <= self.x[rhs]);
                }
                OpCode::Sext8(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] =
                        i64::from(i8::narrowed(self.x[from])).to_unsigned();
                }
                OpCode::Sext16(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] =
                        i64::from(i16::narrowed(self.x[from])).to_unsigned();
                }
                OpCode::Sext32(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] =
                        i64::from(i32::narrowed(self.x[from])).to_unsigned();
                }
                OpCode::Zext8(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = u64::from(u8::narrowed(self.x[from]));
                }
                OpCode::Zext16(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = u64::from(u16::narrowed(self.x[from]));
                }
                OpCode::Zext32(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = u64::from(u32::narrowed(self.x[from]));
                }
                OpCode::XLoad8U32O32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.x[value] = self.read(at, 1);
                }
                OpCode::XLoad8S32O32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    let carried = self.read(at, 1);
                    self.x[value] =
                        i64::from(i8::narrowed(carried)).to_unsigned();
                }
                OpCode::XLoad16LeU32O32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.x[value] = self.read(at, 2);
                }
                OpCode::XLoad16LeS32O32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    let carried = self.read(at, 2);
                    self.x[value] =
                        i64::from(i16::narrowed(carried)).to_unsigned();
                }
                OpCode::XLoad32LeO32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.x[value] = self.read(at, 4);
                }
                OpCode::XLoad64LeO32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.x[value] = self.read(at, 8);
                }
                OpCode::XStore8O32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.write(at, 1, self.x[value]);
                }
                OpCode::XStore16LeO32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.write(at, 2, self.x[value]);
                }
                OpCode::XStore32LeO32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.write(at, 4, self.x[value]);
                }
                OpCode::XStore64LeO32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.write(at, 8, self.x[value]);
                }
                OpCode::Fload32LeO32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.f[value] = self.read(at, 4);
                }
                OpCode::Fload64LeO32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.f[value] = self.read(at, 8);
                }
                OpCode::Fstore32LeO32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.write(at, 4, self.f[value]);
                }
                OpCode::Fstore64LeO32(operands) => {
                    let value = register_index(operands.value.register);
                    let base = register_index(operands.base.register);
                    let at = self.x[base].wrapping_add(
                        i64::from(operands.displacement).to_unsigned(),
                    );
                    self.write(at, 8, self.f[value]);
                }
                OpCode::StackAlloc32(operands) => {
                    self.x[register_index(STACK_POINTER)] -=
                        u64::from(operands.word);
                }
                OpCode::StackFree32(operands) => {
                    self.x[register_index(STACK_POINTER)] +=
                        u64::from(operands.word);
                }
                OpCode::PushFrame(_) | OpCode::PopFrame(_) => {}
                OpCode::PushFrameSave(operands) => {
                    self.saved.push((operands.preserved, self.x));
                }
                OpCode::PopFrameRestore(operands) => {
                    let (mask, held) =
                        self.saved.pop().expect("a matching frame save");
                    assert_eq!(
                        mask, operands.preserved,
                        "mismatched frame masks"
                    );
                    for bit in 0..u32::BITS {
                        let Some(flag) = 1_u32.checked_shl(bit) else {
                            continue;
                        };
                        if mask & flag != 0 {
                            let register = ::polyasm_format::saved::named(bit)
                                .expect("a saved mask bit names one register");
                            let saved = register_index(register);
                            self.x[saved] = held[saved];
                        }
                    }
                }
                OpCode::Call(operands) => self.run(operands.record),
                OpCode::Call1(operands) => self.run(operands.record),
                OpCode::Call2(operands) => self.run(operands.record),
                OpCode::Call3(operands) => self.run(operands.record),
                OpCode::Call4(operands) => self.run(operands.record),
                OpCode::Fadd64(operands) => self.binary64(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs + rhs,
                ),
                OpCode::Fsub64(operands) => self.binary64(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs - rhs,
                ),
                OpCode::Fmul64(operands) => self.binary64(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs * rhs,
                ),
                OpCode::Fdiv64(operands) => self.binary64(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs / rhs,
                ),
                OpCode::Fadd32(operands) => self.binary32(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs + rhs,
                ),
                OpCode::Fsub32(operands) => self.binary32(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs - rhs,
                ),
                OpCode::Fmul32(operands) => self.binary32(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs * rhs,
                ),
                OpCode::Fdiv32(operands) => self.binary32(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs / rhs,
                ),
                OpCode::Fneg64(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.f[into] = (-f64::from_bits(self.f[from])).to_bits();
                }
                OpCode::Fneg32(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.f[into] = u64::from(
                        (-f32::from_bits(u32::narrowed(self.f[from])))
                            .to_bits(),
                    );
                }
                OpCode::Feq64(operands) => self.compare64(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs == rhs,
                ),
                OpCode::Fneq64(operands) => self.compare64(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs != rhs,
                ),
                OpCode::Flt64(operands) => self.compare64(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs < rhs,
                ),
                OpCode::Flteq64(operands) => self.compare64(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs <= rhs,
                ),
                OpCode::Feq32(operands) => self.compare32(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs == rhs,
                ),
                OpCode::Fneq32(operands) => self.compare32(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs != rhs,
                ),
                OpCode::Flt32(operands) => self.compare32(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs < rhs,
                ),
                OpCode::Flteq32(operands) => self.compare32(
                    register_index(operands.into.register),
                    register_index(operands.lhs.register),
                    register_index(operands.rhs.register),
                    |lhs, rhs| lhs <= rhs,
                ),
                OpCode::F64FromX64S(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.f[into] =
                        self.x[from].to_signed().to_f64_rounded().to_bits();
                }
                OpCode::F64FromX64U(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.f[into] = self.x[from].to_f64_rounded().to_bits();
                }
                OpCode::F32FromX64S(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.f[into] = u64::from(
                        self.x[from].to_signed().to_f32_rounded().to_bits(),
                    );
                }
                OpCode::F32FromX64U(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.f[into] =
                        u64::from(self.x[from].to_f32_rounded().to_bits());
                }
                OpCode::X64FromF64S(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] =
                        i64::clamped_from_f64(f64::from_bits(self.f[from]))
                            .to_unsigned();
                }
                OpCode::X64FromF64U(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] =
                        u64::clamped_from_f64(f64::from_bits(self.f[from]));
                }
                OpCode::X64FromF32S(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = i64::clamped_from_f32(f32::from_bits(
                        u32::narrowed(self.f[from]),
                    ))
                    .to_unsigned();
                }
                OpCode::X64FromF32U(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.x[into] = u64::clamped_from_f32(f32::from_bits(
                        u32::narrowed(self.f[from]),
                    ));
                }
                OpCode::F32FromF64(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.f[into] = u64::from(
                        narrowed_to_single(f64::from_bits(self.f[from]))
                            .to_bits(),
                    );
                }
                OpCode::F64FromF32(operands) => {
                    let into = register_index(operands.into.register);
                    let from = register_index(operands.from.register);
                    self.f[into] =
                        f64::from(f32::from_bits(u32::narrowed(self.f[from])))
                            .to_bits();
                }
                other => {
                    panic!("the reference reads no `{:?}`", other.opcode())
                }
            }
            index = next;
        }
    }

    fn binary64(
        &mut self,
        a: usize,
        b: usize,
        c: usize,
        operation: impl Fn(f64, f64) -> f64,
    ) {
        let answer =
            operation(f64::from_bits(self.f[b]), f64::from_bits(self.f[c]));
        self.f[a] = answer.to_bits();
    }

    fn binary32(
        &mut self,
        a: usize,
        b: usize,
        c: usize,
        operation: impl Fn(f32, f32) -> f32,
    ) {
        let answer = operation(
            f32::from_bits(u32::narrowed(self.f[b])),
            f32::from_bits(u32::narrowed(self.f[c])),
        );
        self.f[a] = u64::from(answer.to_bits());
    }

    fn compare64(
        &mut self,
        a: usize,
        b: usize,
        c: usize,
        operation: impl Fn(f64, f64) -> bool,
    ) {
        self.x[a] = u64::from(operation(
            f64::from_bits(self.f[b]),
            f64::from_bits(self.f[c]),
        ));
    }

    fn compare32(
        &mut self,
        a: usize,
        b: usize,
        c: usize,
        operation: impl Fn(f32, f32) -> bool,
    ) {
        self.x[a] = u64::from(operation(
            f32::from_bits(u32::narrowed(self.f[b])),
            f32::from_bits(u32::narrowed(self.f[c])),
        ));
    }
}

#[inline]
fn register_index(register: Register) -> usize {
    register.number().to_usize()
}

/// Lowers one C unit and runs one of its records.
pub fn run_c(source: &str, function: &str, arguments: &[u64]) -> u64 {
    let options = Options::default();
    let base = options.constants_base;
    let ir = CFrontend::new(options)
        .translate(source.as_bytes())
        .unwrap_or_else(|error| panic!("{function}: {error}"));
    let record = ir
        .ordinal(function)
        .unwrap_or_else(|| panic!("the unit defines no `{function}`"));
    let mut machine = Machine::new(&ir, base);
    machine.enter(record, arguments)
}

/// Lowers one C++ unit and runs one of its records, named by its mangling.
pub fn run_cxx(source: &str, mangled: &str, arguments: &[u64]) -> u64 {
    let options = Options::default();
    let base = options.constants_base;
    let ir = CxxFrontend::new(options)
        .translate(source.as_bytes())
        .unwrap_or_else(|error| panic!("{mangled}: {error}"));
    let record = ir.ordinal(mangled).unwrap_or_else(|| {
        let names: Vec<&str> = (0..ir.records())
            .map(|ordinal| ir.record_name(ordinal))
            .collect();
        panic!("the unit defines no `{mangled}`; it has {names:?}")
    });
    let mut machine = Machine::new(&ir, base);
    machine.enter(record, arguments)
}
