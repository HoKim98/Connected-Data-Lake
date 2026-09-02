//! A reference reading of PolyASM, so a test can say what a lowering means.
//!
//! Nothing in the pipeline below this frontend is finished, so a test that
//! only asserted on the shape of the steps would be asserting that the
//! frontend agrees with itself. This interpreter is the second opinion: it
//! reads one `impl Program` through the trait -- `record`, `steps`, `step`,
//! `table` and `constants`, and nothing else -- and runs it. A C function and
//! its lowering can then be checked against the same arithmetic, which is
//! the only claim about a translation worth making.
//!
//! It is a test fixture and lives in `tests/`. It is deliberately not an
//! implementation of the whole ISA: it knows exactly the instructions this
//! frontend emits, and refuses anything else by name, so a lowering that
//! starts emitting something new fails here rather than passing quietly.

#![allow(
    dead_code,
    reason = "one shared fixture, compiled into each test binary, which \
              uses the part of it that its own subject needs"
)]

use ::polyasm_format::{executable::Opcode, ir::Program};
use ::polytime_frontend_c::{CFrontend, CxxFrontend, Frontend, Options};

/// The registers one run carries.
pub const REGISTERS: usize = 32;

/// How many bytes of guest memory one run is given.
pub const MEMORY: usize = 1 << 20;

/// Where the stack pointer starts.
pub const STACK: u64 = (MEMORY as u64) - 4096;

/// The register the stack pointer is.
pub const STACK_POINTER: usize = 30;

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
        let mut memory = vec![0_u8; MEMORY];
        let constants = program.constants();
        let at = constants_base as usize;
        assert!(at + constants.len() < MEMORY, "the constants do not fit");
        memory[at..at + constants.len()].copy_from_slice(constants);
        let mut x = [0_u64; REGISTERS];
        x[STACK_POINTER] = STACK;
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
        let at = at as usize;
        let mut carried = [0_u8; 8];
        carried[..width].copy_from_slice(&self.memory[at..at + width]);
        u64::from_le_bytes(carried)
    }

    fn write(&mut self, at: u64, width: usize, value: u64) {
        let at = at as usize;
        let carried = value.to_le_bytes();
        self.memory[at..at + width].copy_from_slice(&carried[..width]);
    }

    #[expect(clippy::too_many_lines, reason = "one arm per opcode")]
    fn run(&mut self, record: u32) {
        let steps = self.program.steps(record);
        let mut index = 0_u32;
        while index < steps {
            self.taken += 1;
            assert!(self.taken < self.budget, "the run did not terminate");
            let step = self
                .program
                .step(record, index)
                .expect("a step inside the record");
            let r = step.registers;
            let (a, b, c) = (r[0] as usize, r[1] as usize, r[2] as usize);
            let mut next = index + 1;
            match step.opcode {
                Opcode::Nop => {}
                Opcode::Ret => return,
                Opcode::Jump => {
                    next = step
                        .target
                        .expect("a jump names a step")
                }
                Opcode::BrIf => {
                    if self.x[a] != 0 {
                        next = step
                            .target
                            .expect("a taken transfer names a step");
                    }
                }
                Opcode::BrIfNot => {
                    if self.x[a] == 0 {
                        next = step
                            .target
                            .expect("a taken transfer names a step");
                    }
                }
                Opcode::BrIfXeq64 => {
                    if self.x[a] == self.x[b] {
                        next = step
                            .target
                            .expect("a taken transfer names a step");
                    }
                }
                Opcode::BrIfXeq64I32 => {
                    if self.x[a] as i64 == i64::from(step.auxiliary as i32) {
                        next = step
                            .target
                            .expect("a taken transfer names a step");
                    }
                }
                Opcode::BrIfXugteq64U32 => {
                    if self.x[a] >= u64::from(step.auxiliary) {
                        next = step
                            .target
                            .expect("a taken transfer names a step");
                    }
                }
                Opcode::BrTable32 => {
                    let mut arms = vec![None; step.auxiliary as usize];
                    let written = self.program.table(record, index, &mut arms);
                    let slot = self.x[a] as usize;
                    if slot < written
                        && let Some(arm) = arms[slot]
                    {
                        next = arm;
                    }
                }
                Opcode::Xmov => self.x[a] = self.x[b],
                Opcode::Fmov => self.f[a] = self.f[b],
                Opcode::Xzero => self.x[a] = 0,
                Opcode::Xone => self.x[a] = 1,
                Opcode::Xconst8
                | Opcode::Xconst16
                | Opcode::Xconst32
                | Opcode::Xconst64 => self.x[a] = step.immediate as u64,
                Opcode::FConst32 => self.f[a] = u64::from(step.auxiliary),
                Opcode::FConst64 => self.f[a] = step.immediate as u64,
                Opcode::Xadd64 => self.x[a] = self.x[b].wrapping_add(self.x[c]),
                Opcode::Xsub64 => self.x[a] = self.x[b].wrapping_sub(self.x[c]),
                Opcode::XMul64 => self.x[a] = self.x[b].wrapping_mul(self.x[c]),
                Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
                    let operand = if step.opcode == Opcode::Xadd64U8 {
                        step.immediate as u64
                    } else {
                        u64::from(step.auxiliary)
                    };
                    self.x[a] = self.x[b].wrapping_add(operand);
                }
                Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
                    let operand = if step.opcode == Opcode::Xsub64U8 {
                        step.immediate as u64
                    } else {
                        u64::from(step.auxiliary)
                    };
                    self.x[a] = self.x[b].wrapping_sub(operand);
                }
                Opcode::Xmul64S32 => {
                    self.x[a] = self.x[b]
                        .wrapping_mul(i64::from(step.auxiliary as i32) as u64);
                }
                Opcode::XDiv64S => {
                    self.x[a] = (self.x[b] as i64)
                        .wrapping_div(self.x[c] as i64)
                        as u64;
                }
                Opcode::XDiv64U => self.x[a] = self.x[b] / self.x[c],
                Opcode::XRem64S => {
                    self.x[a] = (self.x[b] as i64)
                        .wrapping_rem(self.x[c] as i64)
                        as u64;
                }
                Opcode::XRem64U => self.x[a] = self.x[b] % self.x[c],
                Opcode::Xshl64 => self.x[a] = self.x[b] << (self.x[c] & 63),
                Opcode::Xshr64U => self.x[a] = self.x[b] >> (self.x[c] & 63),
                Opcode::Xshr64S => {
                    self.x[a] = ((self.x[b] as i64) >> (self.x[c] & 63)) as u64;
                }
                Opcode::Xshl64U6 => self.x[a] = self.x[b] << (r[2] & 63),
                Opcode::Xshr64UU6 => self.x[a] = self.x[b] >> (r[2] & 63),
                Opcode::Xshr64SU6 => {
                    self.x[a] = ((self.x[b] as i64) >> (r[2] & 63)) as u64;
                }
                Opcode::XBand64 => self.x[a] = self.x[b] & self.x[c],
                Opcode::XBor64 => self.x[a] = self.x[b] | self.x[c],
                Opcode::XBxor64 => self.x[a] = self.x[b] ^ self.x[c],
                Opcode::XBnot64 => self.x[a] = !self.x[b],
                Opcode::Xneg64 => {
                    self.x[a] = (self.x[b] as i64).wrapping_neg() as u64
                }
                Opcode::Xeq64 => self.x[a] = u64::from(self.x[b] == self.x[c]),
                Opcode::Xneq64 => self.x[a] = u64::from(self.x[b] != self.x[c]),
                Opcode::Xslt64 => {
                    self.x[a] =
                        u64::from((self.x[b] as i64) < (self.x[c] as i64));
                }
                Opcode::Xslteq64 => {
                    self.x[a] =
                        u64::from((self.x[b] as i64) <= (self.x[c] as i64));
                }
                Opcode::Xult64 => self.x[a] = u64::from(self.x[b] < self.x[c]),
                Opcode::Xulteq64 => {
                    self.x[a] = u64::from(self.x[b] <= self.x[c]);
                }
                Opcode::Sext8 => self.x[a] = i64::from(self.x[b] as i8) as u64,
                Opcode::Sext16 => {
                    self.x[a] = i64::from(self.x[b] as i16) as u64
                }
                Opcode::Sext32 => {
                    self.x[a] = i64::from(self.x[b] as i32) as u64
                }
                Opcode::Zext8 => self.x[a] = u64::from(self.x[b] as u8),
                Opcode::Zext16 => self.x[a] = u64::from(self.x[b] as u16),
                Opcode::Zext32 => self.x[a] = u64::from(self.x[b] as u32),
                Opcode::XLoad8U32O32 => {
                    self.x[a] = self.read(self.address(b, &step), 1);
                }
                Opcode::XLoad8S32O32 => {
                    let carried = self.read(self.address(b, &step), 1);
                    self.x[a] = i64::from(carried as i8) as u64;
                }
                Opcode::XLoad16LeU32O32 => {
                    self.x[a] = self.read(self.address(b, &step), 2);
                }
                Opcode::XLoad16LeS32O32 => {
                    let carried = self.read(self.address(b, &step), 2);
                    self.x[a] = i64::from(carried as i16) as u64;
                }
                Opcode::XLoad32LeO32 => {
                    self.x[a] = self.read(self.address(b, &step), 4);
                }
                Opcode::XLoad64LeO32 => {
                    self.x[a] = self.read(self.address(b, &step), 8);
                }
                Opcode::XStore8O32 => {
                    let at = self.address(b, &step);
                    self.write(at, 1, self.x[a]);
                }
                Opcode::XStore16LeO32 => {
                    let at = self.address(b, &step);
                    self.write(at, 2, self.x[a]);
                }
                Opcode::XStore32LeO32 => {
                    let at = self.address(b, &step);
                    self.write(at, 4, self.x[a]);
                }
                Opcode::XStore64LeO32 => {
                    let at = self.address(b, &step);
                    self.write(at, 8, self.x[a]);
                }
                Opcode::Fload32LeO32 => {
                    self.f[a] = self.read(self.address(b, &step), 4);
                }
                Opcode::Fload64LeO32 => {
                    self.f[a] = self.read(self.address(b, &step), 8);
                }
                Opcode::Fstore32LeO32 => {
                    let at = self.address(b, &step);
                    self.write(at, 4, self.f[a]);
                }
                Opcode::Fstore64LeO32 => {
                    let at = self.address(b, &step);
                    self.write(at, 8, self.f[a]);
                }
                Opcode::StackAlloc32 => {
                    self.x[STACK_POINTER] -= u64::from(step.auxiliary);
                }
                Opcode::StackFree32 => {
                    self.x[STACK_POINTER] += u64::from(step.auxiliary);
                }
                Opcode::PushFrame | Opcode::PopFrame => {}
                Opcode::PushFrameSave => {
                    self.saved.push((step.auxiliary, self.x));
                }
                Opcode::PopFrameRestore => {
                    let (mask, held) =
                        self.saved.pop().expect("a matching frame save");
                    assert_eq!(mask, step.auxiliary, "mismatched frame masks");
                    for bit in 0..16 {
                        if mask & (1 << bit) != 0 {
                            self.x[16 + bit] = held[16 + bit];
                        }
                    }
                }
                Opcode::Call
                | Opcode::Call1
                | Opcode::Call2
                | Opcode::Call3
                | Opcode::Call4 => {
                    let callee = step.immediate as u32;
                    self.run(callee);
                }
                Opcode::Fadd64 => self.binary64(a, b, c, |l, r| l + r),
                Opcode::Fsub64 => self.binary64(a, b, c, |l, r| l - r),
                Opcode::Fmul64 => self.binary64(a, b, c, |l, r| l * r),
                Opcode::Fdiv64 => self.binary64(a, b, c, |l, r| l / r),
                Opcode::Fadd32 => self.binary32(a, b, c, |l, r| l + r),
                Opcode::Fsub32 => self.binary32(a, b, c, |l, r| l - r),
                Opcode::Fmul32 => self.binary32(a, b, c, |l, r| l * r),
                Opcode::Fdiv32 => self.binary32(a, b, c, |l, r| l / r),
                Opcode::Fneg64 => {
                    self.f[a] = (-f64::from_bits(self.f[b])).to_bits();
                }
                Opcode::Fneg32 => {
                    self.f[a] = u64::from(
                        (-f32::from_bits(self.f[b] as u32)).to_bits(),
                    );
                }
                Opcode::Feq64 => self.compare64(a, b, c, |l, r| l == r),
                Opcode::Fneq64 => self.compare64(a, b, c, |l, r| l != r),
                Opcode::Flt64 => self.compare64(a, b, c, |l, r| l < r),
                Opcode::Flteq64 => self.compare64(a, b, c, |l, r| l <= r),
                Opcode::Feq32 => self.compare32(a, b, c, |l, r| l == r),
                Opcode::Fneq32 => self.compare32(a, b, c, |l, r| l != r),
                Opcode::Flt32 => self.compare32(a, b, c, |l, r| l < r),
                Opcode::Flteq32 => self.compare32(a, b, c, |l, r| l <= r),
                Opcode::F64FromX64S => {
                    self.f[a] = (self.x[b] as i64 as f64).to_bits();
                }
                Opcode::F64FromX64U => {
                    self.f[a] = (self.x[b] as f64).to_bits();
                }
                Opcode::F32FromX64S => {
                    self.f[a] = u64::from((self.x[b] as i64 as f32).to_bits());
                }
                Opcode::F32FromX64U => {
                    self.f[a] = u64::from((self.x[b] as f32).to_bits());
                }
                Opcode::X64FromF64S => {
                    self.f[a] = self.f[a];
                    self.x[a] = f64::from_bits(self.f[b]) as i64 as u64;
                }
                Opcode::X64FromF64U => {
                    self.x[a] = f64::from_bits(self.f[b]) as u64;
                }
                Opcode::X64FromF32S => {
                    self.x[a] = f32::from_bits(self.f[b] as u32) as i64 as u64;
                }
                Opcode::X64FromF32U => {
                    self.x[a] = f32::from_bits(self.f[b] as u32) as u64;
                }
                Opcode::F32FromF64 => {
                    self.f[a] =
                        u64::from((f64::from_bits(self.f[b]) as f32).to_bits());
                }
                Opcode::F64FromF32 => {
                    self.f[a] =
                        f64::from(f32::from_bits(self.f[b] as u32)).to_bits();
                }
                other => panic!("the reference reads no `{other:?}`"),
            }
            index = next;
        }
    }

    fn address(&self, base: usize, step: &::polyasm_format::ir::Step) -> u64 {
        self.x[base].wrapping_add(step.immediate as u64)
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
            f32::from_bits(self.f[b] as u32),
            f32::from_bits(self.f[c] as u32),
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
            f32::from_bits(self.f[b] as u32),
            f32::from_bits(self.f[c] as u32),
        ));
    }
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
