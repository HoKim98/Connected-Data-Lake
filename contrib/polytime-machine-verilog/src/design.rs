//! The design: the arms of its clocks, the values they write, and a run that
//! steps them.

use ::alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use ::core::fmt::{self, Display, Formatter};

use ::polytime_core::{
    Result,
    ir::{Type, Value},
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, SplitPrimitive},
};

use crate::consts::{ARMS, TRAP};

/// The arm of each landing: the first arm of a record under `None` and the
/// arm of each label of the record under the label.
pub(crate) type Landings = BTreeMap<(u32, Option<u32>), u64>;

/// The arms of one record, the arm each label marks, the labels the arms name
/// and the cells of the frame of the record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Text {
    pub(crate) arms: Vec<Arm>,
    pub(crate) landings: BTreeMap<u32, usize>,
    pub(crate) named: BTreeSet<u32>,
    pub(crate) cells: u32,
}

/// One clock of the design: the writes at its rising edge and the arm after
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Arm {
    pub(crate) writes: Vec<(Place, Expr)>,
    pub(crate) next: Expr,
}

/// One value of 64 bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Expr {
    Const(u64),
    /// The first arm of a record, or the arm one of its labels marks.
    Landing(u32, Option<u32>),
    Read(Place),
    Op(Op, Vec<Expr>),
}

/// One place of the design holding a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// A register of the frame at the depth `d`, or at `d + 1` where the flag
    /// holds.
    Register(u32, bool),
    /// The arm the frame at `d`, or at `d + 1`, returns to.
    Back(bool),
    Answer(u32),
    Global(u32),
    /// The byte of linear memory at an address.
    Memory(Box<Expr>),
    Depth,
    Pc,
}

ops! {
    Op, spelling, apply, [a, b, c];
    Add "(# + #)" => a.wrapping_add(b),
    Sub "(# - #)" => a.wrapping_sub(b),
    Mul "(# * #)" => a.wrapping_mul(b),
    DivU "(# / #)" => a.checked_div(b).unwrap_or(0),
    RemU "(# % #)" => a.checked_rem(b).unwrap_or(0),
    DivS "$unsigned($signed(#) / $signed(#))" => {
        let quotient = a.cast_signed().checked_div(b.cast_signed());
        quotient.unwrap_or(0).cast_unsigned()
    },
    RemS "$unsigned($signed(#) % $signed(#))" => {
        let remainder = a.cast_signed().checked_rem(b.cast_signed());
        remainder.unwrap_or(0).cast_unsigned()
    },
    And "(# & #)" => a & b,
    Or "(# | #)" => a | b,
    Xor "(# ^ #)" => a ^ b,
    Shl "(# << #)" => {
        u32::try_from(b).ok().and_then(|b| a.checked_shl(b)).unwrap_or(0)
    },
    ShrU "(# >> #)" => {
        u32::try_from(b).ok().and_then(|b| a.checked_shr(b)).unwrap_or(0)
    },
    ShrS "$unsigned($signed(#) >>> #)" => {
        (a.cast_signed() >> b.min(63)).cast_unsigned()
    },
    Eq "{63'd0, # == #}" => u64::from(a == b),
    LtU "{63'd0, # < #}" => u64::from(a < b),
    LtS "{63'd0, $signed(#) < $signed(#)}" => {
        u64::from(a.cast_signed() < b.cast_signed())
    },
    Cond "(# ? # : #)" => if a == 0 { c } else { b },
    Clz "clz(#)" => u64::from(a.leading_zeros()),
    Ctz "ctz(#)" => u64::from(a.trailing_zeros()),
    Popcnt "popcnt(#)" => u64::from(a.count_ones()),
}

impl Op {
    /// Answers the operation over `operands`.
    pub(crate) fn of<const N: usize>(self, operands: [Expr; N]) -> Expr {
        Expr::Op(self, operands.into())
    }
}

/// Writes the Verilog spelling of the value, 64 bits wide.
impl Display for Expr {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Const(bits) => write!(f, "64'd{bits}"),
            Self::Landing(record, None) => write!(f, "R{record}"),
            Self::Landing(record, Some(label)) => {
                write!(f, "L{record}_{label}")
            }
            Self::Read(Place::Memory(at)) => {
                write!(f, "{{56'd0, memory[{at}]}}")
            }
            Self::Read(place) => write!(f, "{place}"),
            Self::Op(op, operands) => {
                let mut pieces = op.spelling().split('#');
                f.write_str(pieces.next().unwrap_or_default())?;
                let mut pieces = operands.iter().zip(pieces);
                pieces.try_for_each(|(operand, piece)| {
                    write!(f, "{operand}{piece}")
                })
            }
        }
    }
}

/// Writes the Verilog spelling of the place.
impl Display for Place {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let frame = |up: bool| if up { "d + 1" } else { "d" };
        match self {
            Self::Register(index, up) => {
                write!(f, "x[{}][{index}]", frame(*up))
            }
            Self::Back(up) => write!(f, "back[{}]", frame(*up)),
            Self::Answer(k) => write!(f, "answer[{k}]"),
            Self::Global(k) => write!(f, "g[{k}]"),
            Self::Memory(at) => write!(f, "memory[{at}]"),
            Self::Depth => f.write_str("d"),
            Self::Pc => f.write_str("pc"),
        }
    }
}

/// Writes the arm as the body of its `case` item.
impl Display for Arm {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("begin\n")?;
        for (place, value) in &self.writes {
            writeln!(f, "          {place} <= {value};")?;
        }
        write!(f, "          pc <= {};\n        end", self.next)
    }
}

/// One cell of a run: a register or the return arm of the frame at a depth,
/// an answer, a global, the depth, the arm of the run, or a byte of linear
/// memory.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Cell {
    Register(u64, u32),
    Back(u64),
    Answer(u32),
    Global(usize),
    Depth,
    Pc,
    Byte(usize),
}

/// One run of the design over linear memory and the globals.
pub(crate) struct Run<'a> {
    /// The bits of each cell the run writes; every other cell holds zero.
    pub(crate) cells: BTreeMap<Cell, u64>,
    pub(crate) memory: &'a mut [u8],
    pub(crate) globals: &'a mut [Value],
    /// The arm of each landing.
    pub(crate) landings: &'a Landings,
}

impl Run<'_> {
    /// Steps `arms`, the first at `ARMS`, from the arm of the run up to an arm
    /// where the run rests, and answers that arm.
    pub(crate) fn steps(&mut self, arms: &[&Arm]) -> Result<u64> {
        loop {
            let pc = self.get(Cell::Pc);
            if pc < ARMS {
                return Ok(pc);
            }
            let Some(&arm) = arms.get((pc - ARMS).to_usize()) else {
                bail!(InvalidData, "arm {pc} lies past the design")
            };
            // every write reads the cells as the clock finds them
            let mut writes = Vec::with_capacity(arm.writes.len() + 1);
            for (place, value) in &arm.writes {
                writes.push((self.cell(place)?, self.value(value)?));
            }
            writes.push((Cell::Pc, self.value(&arm.next)?));
            for (cell, bits) in writes {
                match cell {
                    Cell::Byte(at) => self.memory[at] = bits.to_le_bytes()[0],
                    Cell::Global(k) => {
                        let ty = self.globals[k].ty();
                        self.globals[k] = self::value(ty, bits);
                    }
                    _ => _ = self.cells.insert(cell, bits),
                }
            }
        }
    }

    /// Answers the cell of `place`, linear memory and the globals holding it.
    fn cell(&mut self, place: &Place) -> Result<Cell> {
        let depth = self.get(Cell::Depth);
        let frame = |up: bool| depth.wrapping_add(u64::from(up));
        Ok(match *place {
            Place::Register(index, up) => Cell::Register(frame(up), index),
            Place::Back(up) => Cell::Back(frame(up)),
            Place::Answer(k) => Cell::Answer(k),
            Place::Global(k) if k.to_usize() < self.globals.len() => {
                Cell::Global(k.to_usize())
            }
            Place::Global(k) => {
                bail!(InvalidData, "global {k} lies past the end")
            }
            Place::Memory(ref at) => {
                let at = self.value(at)?;
                match usize::try_from(at)
                    .ok()
                    .filter(|&k| k < self.memory.len())
                {
                    Some(k) => Cell::Byte(k),
                    None => bail!(Interrupted, "byte {at:#x} lies past memory"),
                }
            }
            Place::Depth => Cell::Depth,
            Place::Pc => Cell::Pc,
        })
    }

    /// Answers the bits `cell` holds.
    fn get(&self, cell: Cell) -> u64 {
        match cell {
            Cell::Byte(at) => u64::from(self.memory[at]),
            Cell::Global(k) => self::bits(self.globals[k]),
            _ => self.cells.get(&cell).copied().unwrap_or(0),
        }
    }

    /// Answers the bits of `expr`.
    fn value(&mut self, expr: &Expr) -> Result<u64> {
        Ok(match *expr {
            Expr::Const(bits) => bits,
            Expr::Landing(record, label) => {
                let arm = self.landings.get(&(record, label)).copied();
                arm.unwrap_or(TRAP)
            }
            Expr::Read(ref place) => {
                let cell = self.cell(place)?;
                self.get(cell)
            }
            Expr::Op(op, ref operands) => {
                let mut values = [0; 3];
                for (value, operand) in values.iter_mut().zip(operands) {
                    *value = self.value(operand)?;
                }
                op.apply(values)
            }
        })
    }
}

/// Answers the bits of `value`.
pub(crate) fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the value of `ty` the low bits of `bits` hold.
pub(crate) fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(bits.low_half()),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(bits.low_half()),
        Type::F64 => Value::F64(bits),
    }
}

/// Writes the operations from one row each: the variant, its Verilog
/// spelling with `#` for each operand in order, and its bits over the operand
/// bits `a`, `b` and `c`; the invocation names the type, its two methods and
/// the operands.
macro ops(
    $op:ident, $spelling:ident, $apply:ident, [$a:ident, $b:ident, $c:ident];
    $($variant:ident $text:literal => $bits:expr),* $(,)?
) {
    /// One operation over values of 64 bits.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub(crate) enum $op {
        $($variant),*
    }

    impl $op {
        /// Answers the Verilog spelling, `#` standing for each operand in
        /// order.
        const fn $spelling(self) -> &'static str {
            match self {
                $(Self::$variant => $text),*
            }
        }

        /// Answers the bits of the operation over the bits of its operands.
        fn $apply(self, [$a, $b, $c]: [u64; 3]) -> u64 {
            match self {
                $(Self::$variant => $bits),*
            }
        }
    }
}
