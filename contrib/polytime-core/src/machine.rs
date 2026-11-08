//! The Machine role: the target, the state of a guest on it, and the emission
//! of every PolyASM instruction.

use ::alloc::vec::Vec;
use ::wasm_direct_core::error::bail;

use crate::{
    Result,
    consts::{
        EXP_BOUNDS_F32, EXP_BOUNDS_F64, EXP_LN2_F32, EXP_LN2_F64,
        EXP_SERIES_F32, EXP_SERIES_F64,
    },
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Families, Gemm, Instruction, Label, Program, Register, Type,
        Unary, Value,
    },
};

/// What one machine spells, accelerates and demands.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// The families of instructions the machine spells.
    pub spells: Families,
    /// The families of instructions the machine spells with engines of its
    /// own.
    pub accelerates: Families,
    /// The attributes every record placed on the machine holds.
    pub demands: Attributes,
    /// The architecture whose offload hints the machine answers.
    pub architecture: Architecture,
}

/// The state of a guest running on a machine.
pub trait Environment {
    /// Answers the linear memory of the guest.
    fn memory(&mut self) -> &mut [u8];

    /// Grows linear memory by `pages` and answers the count of pages before,
    /// or `None` where it keeps its size.
    fn grow(&mut self, _pages: u64) -> Option<u64> {
        None
    }

    /// Answers the globals of the guest.
    fn globals(&mut self) -> &mut [Value] {
        &mut []
    }

    /// Runs the import of the ordinal `import` on `arguments` and writes its
    /// answers into `results`.
    fn host(
        &mut self,
        import: u32,
        _arguments: &[Value],
        _results: &mut [Value],
    ) -> Result<()> {
        bail!(Unsupported, "import {import} lies outside this environment")
    }

    /// Enters the record of the ordinal `record` with `arguments` and writes
    /// its answers into `results`.
    fn enter(
        &mut self,
        record: u32,
        _arguments: &[Value],
        _results: &mut [Value],
    ) -> Result<()> {
        bail!(Unsupported, "record {record} lies outside this environment")
    }
}

/// Writes every PolyASM instruction for one machine, one method each.
///
/// Every method carries a default body. A base instruction answers
/// `Unsupported` until the machine spells it. A complex instruction expands
/// into base instructions on the same machine, and a machine with engines of
/// its own replaces that expansion with its accelerated spelling.
pub trait Emitter {
    /// Answers a fresh virtual register of `ty`, numbered above every
    /// register the open record names.
    fn register(&mut self, ty: Type) -> Register;

    /// Answers a fresh label of the open record.
    fn label(&mut self) -> Label;

    /// Writes one instruction through the method of its opcode.
    fn emit(&mut self, instruction: &Instruction) -> Result<()> {
        match *instruction {
            Instruction::Label(label) => self.emit_label(label),
            Instruction::Jump(to) => self.emit_jump(to),
            Instruction::Branch { condition, to } => {
                self.emit_branch(condition, to)
            }
            Instruction::Switch {
                index,
                ref targets,
                default,
            } => self.emit_switch(index, targets, default),
            Instruction::Call {
                record,
                ref arguments,
                ref results,
            } => self.emit_call(record, arguments, results),
            Instruction::CallIndirect {
                callee,
                ref arguments,
                ref results,
            } => self.emit_call_indirect(callee, arguments, results),
            Instruction::Host {
                import,
                ref arguments,
                ref results,
            } => self.emit_host(import, arguments, results),
            Instruction::Return(ref values) => self.emit_return(values),
            Instruction::Trap => self.emit_trap(),
            Instruction::Const { to, value } => self.emit_const(to, value),
            Instruction::Move { to, from } => self.emit_move(to, from),
            Instruction::Select {
                to,
                condition,
                then,
                otherwise,
            } => self.emit_select(to, condition, then, otherwise),
            Instruction::Unary { op, to, from } => {
                self.emit_unary(op, to, from)
            }
            Instruction::Binary { op, to, a, b } => {
                self.emit_binary(op, to, a, b)
            }
            Instruction::Compare { op, to, a, b } => {
                self.emit_compare(op, to, a, b)
            }
            Instruction::Convert { op, to, from } => {
                self.emit_convert(op, to, from)
            }
            Instruction::Load { to, access, signed } => {
                self.emit_load(to, access, signed)
            }
            Instruction::Store { from, access } => {
                self.emit_store(from, access)
            }
            Instruction::Atomic {
                op,
                to,
                access,
                value,
            } => self.emit_atomic(op, to, access, value),
            Instruction::Exchange {
                to,
                access,
                expected,
                replacement,
            } => self.emit_exchange(to, access, expected, replacement),
            Instruction::Fence => self.emit_fence(),
            Instruction::GlobalGet { to, global } => {
                self.emit_global_get(to, global)
            }
            Instruction::GlobalSet { global, from } => {
                self.emit_global_set(global, from)
            }
            Instruction::MemorySize { to } => self.emit_memory_size(to),
            Instruction::MemoryGrow { to, pages } => {
                self.emit_memory_grow(to, pages)
            }
            Instruction::MemoryCopy { to, from, length } => {
                self.emit_memory_copy(to, from, length)
            }
            Instruction::MemoryFill { to, value, length } => {
                self.emit_memory_fill(to, value, length)
            }
            Instruction::Exp { to, from } => self.emit_exp(to, from),
            Instruction::Map {
                op,
                element,
                to,
                from,
                count,
            } => self.emit_map(op, element, to, from, count),
            Instruction::Zip {
                op,
                element,
                to,
                a,
                b,
                count,
            } => self.emit_zip(op, element, to, a, b, count),
            Instruction::Reduce {
                op,
                to,
                from,
                count,
            } => self.emit_reduce(op, to, from, count),
            Instruction::Dot { to, a, b, count } => {
                self.emit_dot(to, a, b, count)
            }
            Instruction::Axpy { alpha, x, y, count } => {
                self.emit_axpy(alpha, x, y, count)
            }
            Instruction::Gemm(ref gemm) => self.emit_gemm(gemm),
            Instruction::Softmax {
                element,
                to,
                from,
                count,
            } => self.emit_softmax(element, to, from, count),
        }
    }

    /// Writes `Label`.
    fn emit_label(&mut self, _label: Label) -> Result<()> {
        self::outside("Label")
    }

    /// Writes `Jump`.
    fn emit_jump(&mut self, _to: Label) -> Result<()> {
        self::outside("Jump")
    }

    /// Writes `Branch`.
    fn emit_branch(&mut self, _condition: Register, _to: Label) -> Result<()> {
        self::outside("Branch")
    }

    /// Writes `Switch`.
    fn emit_switch(
        &mut self,
        _index: Register,
        _targets: &[Label],
        _default: Label,
    ) -> Result<()> {
        self::outside("Switch")
    }

    /// Writes `Call`.
    fn emit_call(
        &mut self,
        _record: u32,
        _arguments: &[Register],
        _results: &[Register],
    ) -> Result<()> {
        self::outside("Call")
    }

    /// Writes `CallIndirect`.
    fn emit_call_indirect(
        &mut self,
        _callee: Register,
        _arguments: &[Register],
        _results: &[Register],
    ) -> Result<()> {
        self::outside("CallIndirect")
    }

    /// Writes `Host`.
    fn emit_host(
        &mut self,
        _import: u32,
        _arguments: &[Register],
        _results: &[Register],
    ) -> Result<()> {
        self::outside("Host")
    }

    /// Writes `Return`.
    fn emit_return(&mut self, _values: &[Register]) -> Result<()> {
        self::outside("Return")
    }

    /// Writes `Trap`.
    fn emit_trap(&mut self) -> Result<()> {
        self::outside("Trap")
    }

    /// Writes `Const`.
    fn emit_const(&mut self, _to: Register, _value: Value) -> Result<()> {
        self::outside("Const")
    }

    /// Writes `Move`.
    fn emit_move(&mut self, _to: Register, _from: Register) -> Result<()> {
        self::outside("Move")
    }

    /// Writes `Select`.
    fn emit_select(
        &mut self,
        _to: Register,
        _condition: Register,
        _then: Register,
        _otherwise: Register,
    ) -> Result<()> {
        self::outside("Select")
    }

    /// Writes `Unary`.
    fn emit_unary(
        &mut self,
        _op: Unary,
        _to: Register,
        _from: Register,
    ) -> Result<()> {
        self::outside("Unary")
    }

    /// Writes `Binary`.
    fn emit_binary(
        &mut self,
        _op: Binary,
        _to: Register,
        _a: Register,
        _b: Register,
    ) -> Result<()> {
        self::outside("Binary")
    }

    /// Writes `Compare`.
    fn emit_compare(
        &mut self,
        _op: Compare,
        _to: Register,
        _a: Register,
        _b: Register,
    ) -> Result<()> {
        self::outside("Compare")
    }

    /// Writes `Convert`.
    fn emit_convert(
        &mut self,
        _op: Convert,
        _to: Register,
        _from: Register,
    ) -> Result<()> {
        self::outside("Convert")
    }

    /// Writes `Load`.
    fn emit_load(
        &mut self,
        _to: Register,
        _access: Access,
        _signed: bool,
    ) -> Result<()> {
        self::outside("Load")
    }

    /// Writes `Store`.
    fn emit_store(&mut self, _from: Register, _access: Access) -> Result<()> {
        self::outside("Store")
    }

    /// Writes `Atomic`.
    fn emit_atomic(
        &mut self,
        _op: Atomic,
        _to: Register,
        _access: Access,
        _value: Register,
    ) -> Result<()> {
        self::outside("Atomic")
    }

    /// Writes `Exchange`.
    fn emit_exchange(
        &mut self,
        _to: Register,
        _access: Access,
        _expected: Register,
        _replacement: Register,
    ) -> Result<()> {
        self::outside("Exchange")
    }

    /// Writes `Fence`.
    fn emit_fence(&mut self) -> Result<()> {
        self::outside("Fence")
    }

    /// Writes `GlobalGet`.
    fn emit_global_get(&mut self, _to: Register, _global: u32) -> Result<()> {
        self::outside("GlobalGet")
    }

    /// Writes `GlobalSet`.
    fn emit_global_set(&mut self, _global: u32, _from: Register) -> Result<()> {
        self::outside("GlobalSet")
    }

    /// Writes `MemorySize`.
    fn emit_memory_size(&mut self, _to: Register) -> Result<()> {
        self::outside("MemorySize")
    }

    /// Writes `MemoryGrow`.
    fn emit_memory_grow(
        &mut self,
        _to: Register,
        _pages: Register,
    ) -> Result<()> {
        self::outside("MemoryGrow")
    }

    /// Writes `MemoryCopy` as a byte loop: forward where `to` lies at or
    /// below `from`, and backward from the last byte elsewhere.
    fn emit_memory_copy(
        &mut self,
        to: Register,
        from: Register,
        length: Register,
    ) -> Result<()> {
        let (forward, end) = (self.label(), self.label());
        let ahead = self.register(Type::I32);
        self.emit_compare(Compare::LeU, ahead, to, from)?;
        self.emit_branch(ahead, forward)?;
        let back = self::constant(self, self::integer(to.ty, -1))?;
        let (source, target) = (self.register(to.ty), self.register(to.ty));
        self.emit_binary(Binary::Add, source, from, length)?;
        self.emit_binary(Binary::Add, source, source, back)?;
        self.emit_binary(Binary::Add, target, to, length)?;
        self.emit_binary(Binary::Add, target, target, back)?;
        self::bytewise(self, [source, target], length, back)?;
        self.emit_jump(end)?;
        self.emit_label(forward)?;
        let step = self::constant(self, self::integer(to.ty, 1))?;
        let (source, target) =
            (self::copied(self, from)?, self::copied(self, to)?);
        self::bytewise(self, [source, target], length, step)?;
        self.emit_label(end)
    }

    /// Writes `MemoryFill` as a byte loop.
    fn emit_memory_fill(
        &mut self,
        to: Register,
        value: Register,
        length: Register,
    ) -> Result<()> {
        let target = self::copied(self, to)?;
        let step = self::constant(self, self::integer(to.ty, 1))?;
        self::turns(self, length, &[(target, step)], |emitter| {
            emitter.emit_store(value, self::at(target, Bytes::One))
        })
    }

    /// Writes `Exp` from base instructions: the argument clamps to the range
    /// whose answers round to finite values or to their limits, splits into
    /// `n · ln(2) + r` with `n` a whole number, sums the series of `e^r`, and
    /// scales the sum by `2^n` in two halves so each power stays normal.
    fn emit_exp(&mut self, to: Register, from: Register) -> Result<()> {
        let wide = to.ty == Type::F64;
        let value = |narrow: f32, double: f64| {
            if wide {
                Value::F64(double.to_bits())
            } else {
                Value::F32(narrow.to_bits())
            }
        };
        let (whole, mantissa, bias) = if wide {
            (Type::I64, 52, 1023)
        } else {
            (Type::I32, 23, 127)
        };
        let x = self.register(to.ty);
        let [lower, upper] =
            [0, 1].map(|k| value(EXP_BOUNDS_F32[k], EXP_BOUNDS_F64[k]));
        let lower = self::constant(self, lower)?;
        let upper = self::constant(self, upper)?;
        self.emit_binary(Binary::Max, x, from, lower)?;
        self.emit_binary(Binary::Min, x, x, upper)?;
        let log2e =
            value(::core::f32::consts::LOG2_E, ::core::f64::consts::LOG2_E);
        let log2e = self::constant(self, log2e)?;
        let n = self.register(to.ty);
        self.emit_binary(Binary::Mul, n, x, log2e)?;
        self.emit_unary(Unary::Nearest, n, n)?;
        let part = self.register(to.ty);
        for (narrow, double) in EXP_LN2_F32.into_iter().zip(EXP_LN2_F64) {
            let ln2 = self::constant(self, value(narrow, double))?;
            self.emit_binary(Binary::Mul, part, n, ln2)?;
            self.emit_binary(Binary::Sub, x, x, part)?;
        }
        let series: Vec<Value> = if wide {
            EXP_SERIES_F64
                .iter()
                .map(|c| Value::F64(c.to_bits()))
                .collect()
        } else {
            EXP_SERIES_F32
                .iter()
                .map(|c| Value::F32(c.to_bits()))
                .collect()
        };
        let sum = self::constant(self, self::zero(to.ty))?;
        for &c in series.iter().rev() {
            let c = self::constant(self, c)?;
            self.emit_binary(Binary::Mul, sum, sum, x)?;
            self.emit_binary(Binary::Add, sum, sum, c)?;
        }
        let rest = self.register(whole);
        self.emit_convert(Convert::TruncSatS, rest, n)?;
        let one = self::constant(self, self::integer(whole, 1))?;
        let half = self.register(whole);
        self.emit_binary(Binary::ShrS, half, rest, one)?;
        self.emit_binary(Binary::Sub, rest, rest, half)?;
        let bias = self::constant(self, self::integer(whole, bias))?;
        let mantissa = self::constant(self, self::integer(whole, mantissa))?;
        let scale = self.register(to.ty);
        for half in [half, rest] {
            self.emit_binary(Binary::Add, half, half, bias)?;
            self.emit_binary(Binary::Shl, half, half, mantissa)?;
            self.emit_convert(Convert::Reinterpret, scale, half)?;
            self.emit_binary(Binary::Mul, sum, sum, scale)?;
        }
        self.emit_move(to, sum)
    }

    /// Writes `Map` as an element loop over `Unary`.
    fn emit_map(
        &mut self,
        op: Unary,
        element: Type,
        to: Register,
        from: Register,
        count: Register,
    ) -> Result<()> {
        let step = self::step(self, to.ty, element)?;
        let (source, target) =
            (self::copied(self, from)?, self::copied(self, to)?);
        let item = self.register(element);
        self::turns(self, count, &[(source, step), (target, step)], |emitter| {
            emitter.emit_load(
                item,
                self::at(source, element.bytes()),
                false,
            )?;
            emitter.emit_unary(op, item, item)?;
            emitter.emit_store(item, self::at(target, element.bytes()))
        })
    }

    /// Writes `Zip` as an element loop over `Binary`.
    fn emit_zip(
        &mut self,
        op: Binary,
        element: Type,
        to: Register,
        a: Register,
        b: Register,
        count: Register,
    ) -> Result<()> {
        let step = self::step(self, to.ty, element)?;
        let (left, right) = (self::copied(self, a)?, self::copied(self, b)?);
        let target = self::copied(self, to)?;
        let (x, y) = (self.register(element), self.register(element));
        let cursors = [(left, step), (right, step), (target, step)];
        self::turns(self, count, &cursors, |emitter| {
            emitter.emit_load(x, self::at(left, element.bytes()), false)?;
            emitter.emit_load(y, self::at(right, element.bytes()), false)?;
            emitter.emit_binary(op, x, x, y)?;
            emitter.emit_store(x, self::at(target, element.bytes()))
        })
    }

    /// Writes `Reduce` as an element loop folding into `to`.
    fn emit_reduce(
        &mut self,
        op: Binary,
        to: Register,
        from: Register,
        count: Register,
    ) -> Result<()> {
        let step = self::step(self, from.ty, to.ty)?;
        let source = self::copied(self, from)?;
        let item = self.register(to.ty);
        self::turns(self, count, &[(source, step)], |emitter| {
            emitter.emit_load(item, self::at(source, to.ty.bytes()), false)?;
            emitter.emit_binary(op, to, to, item)
        })
    }

    /// Writes `Dot` as an element loop adding each product into `to`.
    fn emit_dot(
        &mut self,
        to: Register,
        a: Register,
        b: Register,
        count: Register,
    ) -> Result<()> {
        let step = self::step(self, a.ty, to.ty)?;
        let (left, right) = (self::copied(self, a)?, self::copied(self, b)?);
        let (x, y) = (self.register(to.ty), self.register(to.ty));
        self::turns(self, count, &[(left, step), (right, step)], |emitter| {
            emitter.emit_load(x, self::at(left, to.ty.bytes()), false)?;
            emitter.emit_load(y, self::at(right, to.ty.bytes()), false)?;
            emitter.emit_binary(Binary::Mul, x, x, y)?;
            emitter.emit_binary(Binary::Add, to, to, x)
        })
    }

    /// Writes `Axpy` as an element loop.
    fn emit_axpy(
        &mut self,
        alpha: Register,
        x: Register,
        y: Register,
        count: Register,
    ) -> Result<()> {
        let step = self::step(self, x.ty, alpha.ty)?;
        let (source, target) = (self::copied(self, x)?, self::copied(self, y)?);
        let (item, sum) = (self.register(alpha.ty), self.register(alpha.ty));
        self::turns(self, count, &[(source, step), (target, step)], |emitter| {
            emitter.emit_load(
                item,
                self::at(source, alpha.ty.bytes()),
                false,
            )?;
            emitter.emit_load(
                sum,
                self::at(target, alpha.ty.bytes()),
                false,
            )?;
            emitter.emit_binary(Binary::Mul, item, item, alpha)?;
            emitter.emit_binary(Binary::Add, sum, sum, item)?;
            emitter.emit_store(sum, self::at(target, alpha.ty.bytes()))
        })
    }

    /// Writes `Gemm` as three nested loops: rows of `c`, columns of `c`, and
    /// the depth each element of `c` sums over.
    fn emit_gemm(&mut self, gemm: &Gemm) -> Result<()> {
        let Gemm {
            element,
            rows,
            columns,
            depth,
            a,
            b,
            c,
        } = *gemm;
        let bytes = element.bytes();
        let step = self::step(self, a.address.ty, element)?;
        let mut lines = [a.stride, b.stride, c.stride];
        for line in &mut lines {
            let scaled = self.register(line.ty);
            self.emit_binary(Binary::Mul, scaled, *line, step)?;
            *line = scaled;
        }
        let [line_a, line_b, line_c] = lines;
        let (left, out) = (
            self::copied(self, a.address)?,
            self::copied(self, c.address)?,
        );
        let zero = self::constant(self, self::zero(element))?;
        let (x, y, sum) = (
            self.register(element),
            self.register(element),
            self.register(element),
        );
        self::turns(self, rows, &[(left, line_a), (out, line_c)], |emitter| {
            let top = self::copied(emitter, b.address)?;
            let cell = self::copied(emitter, out)?;
            self::turns(
                emitter,
                columns,
                &[(top, step), (cell, step)],
                |emitter| {
                    let across = self::copied(emitter, left)?;
                    let down = self::copied(emitter, top)?;
                    emitter.emit_move(sum, zero)?;
                    let cursors = [(across, step), (down, line_b)];
                    self::turns(emitter, depth, &cursors, |emitter| {
                        emitter.emit_load(x, self::at(across, bytes), false)?;
                        emitter.emit_load(y, self::at(down, bytes), false)?;
                        emitter.emit_binary(Binary::Mul, x, x, y)?;
                        emitter.emit_binary(Binary::Add, sum, sum, x)
                    })?;
                    emitter.emit_store(sum, self::at(cell, bytes))
                },
            )
        })
    }

    /// Writes `Softmax` from `Reduce` and `Exp`: the largest element, the
    /// exponential of each element less it with their sum, and the division
    /// of each exponential by the sum.
    fn emit_softmax(
        &mut self,
        element: Type,
        to: Register,
        from: Register,
        count: Register,
    ) -> Result<()> {
        let bytes = element.bytes();
        let step = self::step(self, from.ty, element)?;
        let peak =
            self::constant(self, self::float(element, f32::NEG_INFINITY))?;
        self.emit_reduce(Binary::Max, peak, from, count)?;
        let total = self::constant(self, self::zero(element))?;
        let (source, target) =
            (self::copied(self, from)?, self::copied(self, to)?);
        let item = self.register(element);
        self::turns(
            self,
            count,
            &[(source, step), (target, step)],
            |emitter| {
                emitter.emit_load(item, self::at(source, bytes), false)?;
                emitter.emit_binary(Binary::Sub, item, item, peak)?;
                emitter.emit_exp(item, item)?;
                emitter.emit_binary(Binary::Add, total, total, item)?;
                emitter.emit_store(item, self::at(target, bytes))
            },
        )?;
        let target = self::copied(self, to)?;
        self::turns(self, count, &[(target, step)], |emitter| {
            emitter.emit_load(item, self::at(target, bytes), false)?;
            emitter.emit_binary(Binary::Div, item, item, total)?;
            emitter.emit_store(item, self::at(target, bytes))
        })
    }
}

/// The Machine role: one target, the guest state on it and its emission.
pub trait Machine: Emitter + Environment {
    /// Answers what this machine spells, accelerates and demands.
    fn capabilities(&self) -> Capabilities;

    /// Opens the record of the ordinal `record` of `program` for emission.
    fn open(&mut self, program: &Program, record: u32) -> Result<()>;

    /// Closes the open record and answers the bytes its code spans.
    fn close(&mut self) -> Result<usize>;
}

/// The environment of a guest with zero bytes of memory.
impl Environment for () {
    fn memory(&mut self) -> &mut [u8] {
        &mut []
    }
}

/// The emitter that spells zero instructions.
impl Emitter for () {
    fn label(&mut self) -> Label {
        Label(0)
    }

    fn register(&mut self, ty: Type) -> Register {
        Register { index: 0, ty }
    }
}

/// The machine that spells zero instructions.
impl Machine for () {
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    fn close(&mut self) -> Result<usize> {
        Ok(0)
    }

    fn open(&mut self, _program: &Program, _record: u32) -> Result<()> {
        Ok(())
    }
}

/// Answers the access of one element at `address`.
const fn at(address: Register, bytes: Bytes) -> Access {
    Access {
        address,
        offset: 0,
        bytes,
        atomic: false,
    }
}

/// Copies `length` bytes, the source and the target cursors moving by `step`
/// after each byte.
fn bytewise<E: Emitter + ?Sized>(
    emitter: &mut E,
    [source, target]: [Register; 2],
    length: Register,
    step: Register,
) -> Result<()> {
    let byte = emitter.register(Type::I32);
    self::turns(
        emitter,
        length,
        &[(source, step), (target, step)],
        |emitter| {
            emitter.emit_load(byte, self::at(source, Bytes::One), false)?;
            emitter.emit_store(byte, self::at(target, Bytes::One))
        },
    )
}

/// Writes `value` into a fresh register and answers the register.
fn constant<E: Emitter + ?Sized>(
    emitter: &mut E,
    value: Value,
) -> Result<Register> {
    let to = emitter.register(value.ty());
    emitter.emit_const(to, value)?;
    Ok(to)
}

/// Copies `from` into a fresh register and answers the register.
fn copied<E: Emitter + ?Sized>(
    emitter: &mut E,
    from: Register,
) -> Result<Register> {
    let to = emitter.register(from.ty);
    emitter.emit_move(to, from)?;
    Ok(to)
}

/// Answers a float of `ty` holding `x`.
fn float(ty: Type, x: f32) -> Value {
    match ty {
        Type::F64 => Value::F64(f64::from(x).to_bits()),
        _ => Value::F32(x.to_bits()),
    }
}

/// Answers an integer of `ty` holding `n`.
fn integer(ty: Type, n: i32) -> Value {
    match ty {
        Type::I64 => Value::I64(i64::from(n).cast_unsigned()),
        _ => Value::I32(n.cast_unsigned()),
    }
}

/// Answers the `Unsupported` stop of an instruction outside this machine.
fn outside(instruction: &str) -> Result<()> {
    bail!(Unsupported, "{instruction} lies outside this machine")
}

/// Writes the bytes of one `element` into a fresh register of the address
/// type `address` and answers the register.
fn step<E: Emitter + ?Sized>(
    emitter: &mut E,
    address: Type,
    element: Type,
) -> Result<Register> {
    let bytes = i32::from(element.bytes().count());
    self::constant(emitter, self::integer(address, bytes))
}

/// Writes a loop that runs `body` `count` times and adds each step to its
/// cursor after every turn.
fn turns<E: Emitter + ?Sized>(
    emitter: &mut E,
    count: Register,
    cursors: &[(Register, Register)],
    body: impl FnOnce(&mut E) -> Result<()>,
) -> Result<()> {
    let left = self::copied(emitter, count)?;
    let one = self::constant(emitter, self::integer(count.ty, 1))?;
    let done = emitter.register(Type::I32);
    let (top, end) = (emitter.label(), emitter.label());
    emitter.emit_label(top)?;
    emitter.emit_unary(Unary::Eqz, done, left)?;
    emitter.emit_branch(done, end)?;
    body(emitter)?;
    for &(cursor, step) in cursors {
        emitter.emit_binary(Binary::Add, cursor, cursor, step)?;
    }
    emitter.emit_binary(Binary::Sub, left, left, one)?;
    emitter.emit_jump(top)?;
    emitter.emit_label(end)
}

/// Answers the zero of `ty`.
const fn zero(ty: Type) -> Value {
    match ty {
        Type::I32 => Value::I32(0),
        Type::I64 => Value::I64(0),
        Type::F32 => Value::F32(0),
        Type::F64 => Value::F64(0),
    }
}
