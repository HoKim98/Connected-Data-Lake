use ::alloc::{collections::BTreeMap, vec::Vec};
use ::polyasm_format::{
    access::{AddressFamily, Direction, Value},
    ir::{Program, Site},
    operands::OpCode,
    register::Register,
    transfer::{self, Landings, Onward},
};
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use super::{
    BoundsPlugin,
    scalar::{Arithmetic, Number, Relation},
};

#[derive(Clone)]
struct State {
    registers: [Number; Register::WIDTH],
}

impl State {
    fn unknown() -> Self {
        Self {
            registers: [Number::unknown(); Register::WIDTH],
        }
    }

    fn read(&self, register: Register) -> Number {
        self.registers[usize::from(register.number())]
    }

    fn write(&mut self, register: Register, value: Number) {
        self.registers[usize::from(register.number())] = value;
    }

    fn join(&mut self, other: &Self) {
        for (left, right) in self.registers.iter_mut().zip(&other.registers) {
            *left = left.joined(*right);
        }
    }

    fn branch(
        &self,
        lhs: Register,
        rhs: Operand,
        width: u32,
        relation: Relation,
        taken: bool,
        reverse: bool,
    ) -> Option<Self> {
        if matches!(rhs, Operand::Register(register) if register == lhs) {
            let answer = matches!(
                relation,
                Relation::Equal
                    | Relation::LessEqual
                    | Relation::SignedLessEqual
            );
            return (answer == taken).then(|| self.clone());
        }
        let left = self.read(lhs);
        let right = match rhs {
            Operand::Register(register) => self.read(register),
            Operand::Immediate(value) => Number::constant(value),
        };
        let (left, right) = if reverse {
            let (right, left) =
                Number::branch(right, left, width, relation, taken)?;
            (left, right)
        } else {
            Number::branch(left, right, width, relation, taken)?
        };
        let mut answer = self.clone();
        answer.write(lhs, left);
        if let Operand::Register(register) = rhs {
            answer.write(register, right);
        }
        Some(answer)
    }
}

#[derive(Copy, Clone)]
enum Operand {
    Register(Register),
    Immediate(u64),
}

struct Branch {
    target: u32,
    taken: Option<State>,
    onward: Option<State>,
}

fn branch(op: OpCode<'_>, state: &State) -> Option<Branch> {
    macro_rules! relation {
        ($o:ident, $width:expr, $relation:ident, $rhs:expr, $reverse:expr) => {{
            Some(Branch {
                target: $o.target,
                taken: state.branch(
                    $o.lhs.register,
                    $rhs,
                    $width,
                    Relation::$relation,
                    true,
                    $reverse,
                ),
                onward: state.branch(
                    $o.lhs.register,
                    $rhs,
                    $width,
                    Relation::$relation,
                    false,
                    $reverse,
                ),
            })
        }};
    }
    match op {
        OpCode::BrIf(o) => Some(Branch {
            target: o.target,
            taken: state.branch(
                o.condition.register,
                Operand::Immediate(0),
                64,
                Relation::Different,
                true,
                false,
            ),
            onward: state.branch(
                o.condition.register,
                Operand::Immediate(0),
                64,
                Relation::Different,
                false,
                false,
            ),
        }),
        OpCode::BrIfNot(o) => Some(Branch {
            target: o.target,
            taken: state.branch(
                o.condition.register,
                Operand::Immediate(0),
                64,
                Relation::Equal,
                true,
                false,
            ),
            onward: state.branch(
                o.condition.register,
                Operand::Immediate(0),
                64,
                Relation::Equal,
                false,
                false,
            ),
        }),
        OpCode::BrIfXeq32(o) => {
            relation!(o, 32, Equal, Operand::Register(o.rhs.register), false)
        }
        OpCode::BrIfXneq32(o) => relation!(
            o,
            32,
            Different,
            Operand::Register(o.rhs.register),
            false
        ),
        OpCode::BrIfXslt32(o) => relation!(
            o,
            32,
            SignedLess,
            Operand::Register(o.rhs.register),
            false
        ),
        OpCode::BrIfXslteq32(o) => relation!(
            o,
            32,
            SignedLessEqual,
            Operand::Register(o.rhs.register),
            false
        ),
        OpCode::BrIfXult32(o) => {
            relation!(o, 32, Less, Operand::Register(o.rhs.register), false)
        }
        OpCode::BrIfXulteq32(o) => relation!(
            o,
            32,
            LessEqual,
            Operand::Register(o.rhs.register),
            false
        ),
        OpCode::BrIfXeq32I8(o) => relation!(
            o,
            32,
            Equal,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXeq32I32(o) => relation!(
            o,
            32,
            Equal,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXneq32I8(o) => relation!(
            o,
            32,
            Different,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXneq32I32(o) => relation!(
            o,
            32,
            Different,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslt32I8(o) => relation!(
            o,
            32,
            SignedLess,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslt32I32(o) => relation!(
            o,
            32,
            SignedLess,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXsgt32I8(o) => relation!(
            o,
            32,
            SignedLess,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXsgt32I32(o) => relation!(
            o,
            32,
            SignedLess,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXslteq32I8(o) => relation!(
            o,
            32,
            SignedLessEqual,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslteq32I32(o) => relation!(
            o,
            32,
            SignedLessEqual,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXsgteq32I8(o) => relation!(
            o,
            32,
            SignedLessEqual,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXsgteq32I32(o) => relation!(
            o,
            32,
            SignedLessEqual,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXult32U8(o) => {
            relation!(o, 32, Less, Operand::Immediate(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXult32U32(o) => {
            relation!(o, 32, Less, Operand::Immediate(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXugt32U8(o) => {
            relation!(o, 32, Less, Operand::Immediate(u64::from(o.rhs)), true)
        }
        OpCode::BrIfXugt32U32(o) => {
            relation!(o, 32, Less, Operand::Immediate(u64::from(o.rhs)), true)
        }
        OpCode::BrIfXulteq32U8(o) => relation!(
            o,
            32,
            LessEqual,
            Operand::Immediate(u64::from(o.rhs)),
            false
        ),
        OpCode::BrIfXulteq32U32(o) => relation!(
            o,
            32,
            LessEqual,
            Operand::Immediate(u64::from(o.rhs)),
            false
        ),
        OpCode::BrIfXugteq32U8(o) => relation!(
            o,
            32,
            LessEqual,
            Operand::Immediate(u64::from(o.rhs)),
            true
        ),
        OpCode::BrIfXugteq32U32(o) => relation!(
            o,
            32,
            LessEqual,
            Operand::Immediate(u64::from(o.rhs)),
            true
        ),
        OpCode::BrIfXeq64(o) => {
            relation!(o, 64, Equal, Operand::Register(o.rhs.register), false)
        }
        OpCode::BrIfXneq64(o) => relation!(
            o,
            64,
            Different,
            Operand::Register(o.rhs.register),
            false
        ),
        OpCode::BrIfXslt64(o) => relation!(
            o,
            64,
            SignedLess,
            Operand::Register(o.rhs.register),
            false
        ),
        OpCode::BrIfXslteq64(o) => relation!(
            o,
            64,
            SignedLessEqual,
            Operand::Register(o.rhs.register),
            false
        ),
        OpCode::BrIfXult64(o) => {
            relation!(o, 64, Less, Operand::Register(o.rhs.register), false)
        }
        OpCode::BrIfXulteq64(o) => relation!(
            o,
            64,
            LessEqual,
            Operand::Register(o.rhs.register),
            false
        ),
        OpCode::BrIfXeq64I8(o) => relation!(
            o,
            64,
            Equal,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXeq64I32(o) => relation!(
            o,
            64,
            Equal,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXneq64I8(o) => relation!(
            o,
            64,
            Different,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXneq64I32(o) => relation!(
            o,
            64,
            Different,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslt64I8(o) => relation!(
            o,
            64,
            SignedLess,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslt64I32(o) => relation!(
            o,
            64,
            SignedLess,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXsgt64I8(o) => relation!(
            o,
            64,
            SignedLess,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXsgt64I32(o) => relation!(
            o,
            64,
            SignedLess,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXslteq64I8(o) => relation!(
            o,
            64,
            SignedLessEqual,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXslteq64I32(o) => relation!(
            o,
            64,
            SignedLessEqual,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            false
        ),
        OpCode::BrIfXsgteq64I8(o) => relation!(
            o,
            64,
            SignedLessEqual,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXsgteq64I32(o) => relation!(
            o,
            64,
            SignedLessEqual,
            Operand::Immediate(i64::from(o.rhs.cast_signed()).cast_unsigned()),
            true
        ),
        OpCode::BrIfXult64U8(o) => {
            relation!(o, 64, Less, Operand::Immediate(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXult64U32(o) => {
            relation!(o, 64, Less, Operand::Immediate(u64::from(o.rhs)), false)
        }
        OpCode::BrIfXugt64U8(o) => {
            relation!(o, 64, Less, Operand::Immediate(u64::from(o.rhs)), true)
        }
        OpCode::BrIfXugt64U32(o) => {
            relation!(o, 64, Less, Operand::Immediate(u64::from(o.rhs)), true)
        }
        OpCode::BrIfXulteq64U8(o) => relation!(
            o,
            64,
            LessEqual,
            Operand::Immediate(u64::from(o.rhs)),
            false
        ),
        OpCode::BrIfXulteq64U32(o) => relation!(
            o,
            64,
            LessEqual,
            Operand::Immediate(u64::from(o.rhs)),
            false
        ),
        OpCode::BrIfXugteq64U8(o) => relation!(
            o,
            64,
            LessEqual,
            Operand::Immediate(u64::from(o.rhs)),
            true
        ),
        OpCode::BrIfXugteq64U32(o) => relation!(
            o,
            64,
            LessEqual,
            Operand::Immediate(u64::from(o.rhs)),
            true
        ),
        _ => None,
    }
}

fn access(
    bounds: &BoundsPlugin,
    state: &State,
    site: Site,
    op: OpCode<'_>,
    base: Register,
    displacement: i32,
) -> Result<()> {
    let Some(access) = op.opcode().access() else {
        return Ok(());
    };
    if !matches!(access.family, AddressFamily::Offset | AddressFamily::Zero) {
        return Ok(());
    }
    let address = state.read(base);
    let address = if access.address_bytes == 4 {
        address.narrow()
    } else {
        address
    };
    let (low, high) = address.unsigned();
    let displaced = |value: u64| {
        if displacement >= 0 {
            value.checked_add(i64::from(displacement).cast_unsigned())
        } else {
            value.checked_sub(i64::from(displacement).unsigned_abs())
        }
    };
    let Some((low, high)) = displaced(low).zip(displaced(high)) else {
        return Ok(());
    };
    if access.address_bytes == 4 && high > u64::from(u32::MAX) {
        return Ok(());
    }
    let width = u64::from(access.width.bytes());
    let intersects = |base: u64, bytes: u64| {
        let Some(last) = bytes
            .checked_sub(width)
            .and_then(|bytes| base.checked_add(bytes))
        else {
            return false;
        };
        low <= last && high >= base
    };
    if !intersects(0, bounds.linear_bytes)
        && !intersects(bounds.stack_base, bounds.stack_bytes)
    {
        bail!(
            InvalidInput,
            "Bounds access outside windows in record {} at step {}",
            site.record,
            site.index
        );
    }
    if matches!(
        access.direction,
        Direction::Write | Direction::ReadModifyWrite
    ) && high < bounds.read_only_bytes
    {
        bail!(
            InvalidInput,
            "Bounds write reaches read span in record {} at step {}",
            site.record,
            site.index
        );
    }
    Ok(())
}

fn execute(
    bounds: &BoundsPlugin,
    state: &mut State,
    site: Site,
    op: OpCode<'_>,
) -> Result<()> {
    macro_rules! binary {
        ($o:ident, $width:expr, $operation:ident) => {
            state.write(
                $o.into.register,
                state.read($o.lhs.register).arithmetic(
                    state.read($o.rhs.register),
                    $width,
                    Arithmetic::$operation,
                ),
            )
        };
    }
    macro_rules! immediate {
        ($o:ident, $width:expr, $operation:ident, $value:expr) => {
            state.write(
                $o.into.register,
                state.read($o.from.register).arithmetic(
                    Number::constant($value),
                    $width,
                    Arithmetic::$operation,
                ),
            )
        };
    }
    macro_rules! load {
        ($o:ident) => {{
            access(bounds, state, site, op, $o.base.register, $o.displacement)?;
            let description = op.opcode().access().unwrap();
            let signed =
                matches!(description.value, Value::Integer { signed: true });
            state.write(
                $o.value.register,
                Number::loaded(description.width.bytes(), signed),
            );
        }};
    }
    macro_rules! store {
        ($o:ident) => {
            access(bounds, state, site, op, $o.base.register, $o.displacement)?
        };
    }
    match op {
        OpCode::Nop(_) | OpCode::Ret(_) | OpCode::Jump(_) => {}
        OpCode::Xzero(o) => state.write(o.into.register, Number::constant(0)),
        OpCode::Xone(o) => state.write(o.into.register, Number::constant(1)),
        OpCode::Xconst8(o) => state.write(
            o.into.register,
            Number::constant(i64::from(o.immediate).cast_unsigned()),
        ),
        OpCode::Xconst16(o) => state.write(
            o.into.register,
            Number::constant(i64::from(o.immediate).cast_unsigned()),
        ),
        OpCode::Xconst32(o) => state.write(
            o.into.register,
            Number::constant(i64::from(o.immediate).cast_unsigned()),
        ),
        OpCode::Xconst64(o) => state.write(
            o.into.register,
            Number::constant(o.immediate.cast_unsigned()),
        ),
        OpCode::Xmov(o) => {
            state.write(o.into.register, state.read(o.from.register))
        }
        OpCode::Xadd32(o) => binary!(o, 32, Add),
        OpCode::Xsub32(o) => binary!(o, 32, Subtract),
        OpCode::XMul32(o) => binary!(o, 32, Multiply),
        OpCode::XBand32(o) => binary!(o, 32, And),
        OpCode::XBor32(o) => binary!(o, 32, Or),
        OpCode::XBxor32(o) => binary!(o, 32, Xor),
        OpCode::Xshl32(o) => binary!(o, 32, Left),
        OpCode::Xshr32U(o) => binary!(o, 32, Right),
        OpCode::Xshr32S(o) => binary!(o, 32, SignedRight),
        OpCode::Xadd32U8(o) => immediate!(o, 32, Add, u64::from(o.immediate)),
        OpCode::Xadd32U32(o) => immediate!(o, 32, Add, u64::from(o.immediate)),
        OpCode::Xsub32U8(o) => {
            immediate!(o, 32, Subtract, u64::from(o.immediate))
        }
        OpCode::Xsub32U32(o) => {
            immediate!(o, 32, Subtract, u64::from(o.immediate))
        }
        OpCode::Xmul32S8(o) => {
            immediate!(o, 32, Multiply, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xmul32S32(o) => immediate!(
            o,
            32,
            Multiply,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xband32S8(o) => {
            immediate!(o, 32, And, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xband32S32(o) => immediate!(
            o,
            32,
            And,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xbor32S8(o) => {
            immediate!(o, 32, Or, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xbor32S32(o) => immediate!(
            o,
            32,
            Or,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xbxor32S8(o) => {
            immediate!(o, 32, Xor, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xbxor32S32(o) => immediate!(
            o,
            32,
            Xor,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xshl32U6(o) => immediate!(o, 32, Left, u64::from(o.by)),
        OpCode::Xshr32UU6(o) => immediate!(o, 32, Right, u64::from(o.by)),
        OpCode::Xshr32SU6(o) => immediate!(o, 32, SignedRight, u64::from(o.by)),
        OpCode::Xadd64(o) => binary!(o, 64, Add),
        OpCode::Xsub64(o) => binary!(o, 64, Subtract),
        OpCode::XMul64(o) => binary!(o, 64, Multiply),
        OpCode::XBand64(o) => binary!(o, 64, And),
        OpCode::XBor64(o) => binary!(o, 64, Or),
        OpCode::XBxor64(o) => binary!(o, 64, Xor),
        OpCode::Xshl64(o) => binary!(o, 64, Left),
        OpCode::Xshr64U(o) => binary!(o, 64, Right),
        OpCode::Xshr64S(o) => binary!(o, 64, SignedRight),
        OpCode::Xadd64U8(o) => immediate!(o, 64, Add, u64::from(o.immediate)),
        OpCode::Xadd64U32(o) => immediate!(o, 64, Add, u64::from(o.immediate)),
        OpCode::Xsub64U8(o) => {
            immediate!(o, 64, Subtract, u64::from(o.immediate))
        }
        OpCode::Xsub64U32(o) => {
            immediate!(o, 64, Subtract, u64::from(o.immediate))
        }
        OpCode::Xmul64S8(o) => {
            immediate!(o, 64, Multiply, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xmul64S32(o) => immediate!(
            o,
            64,
            Multiply,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xband64S8(o) => {
            immediate!(o, 64, And, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xband64S32(o) => immediate!(
            o,
            64,
            And,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xbor64S8(o) => {
            immediate!(o, 64, Or, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xbor64S32(o) => immediate!(
            o,
            64,
            Or,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xbxor64S8(o) => {
            immediate!(o, 64, Xor, i64::from(o.immediate).cast_unsigned())
        }
        OpCode::Xbxor64S32(o) => immediate!(
            o,
            64,
            Xor,
            i64::from(o.immediate.cast_signed()).cast_unsigned()
        ),
        OpCode::Xshl64U6(o) => immediate!(o, 64, Left, u64::from(o.by)),
        OpCode::Xshr64UU6(o) => immediate!(o, 64, Right, u64::from(o.by)),
        OpCode::Xshr64SU6(o) => immediate!(o, 64, SignedRight, u64::from(o.by)),
        OpCode::XLoad8U32O32(o) => load!(o),
        OpCode::XLoad8S32O32(o) => load!(o),
        OpCode::XLoad16LeU32O32(o) => load!(o),
        OpCode::XLoad16LeS32O32(o) => load!(o),
        OpCode::XLoad32LeO32(o) => load!(o),
        OpCode::XLoad64LeO32(o) => load!(o),
        OpCode::XLoad8U32Z(o) => load!(o),
        OpCode::XLoad8S32Z(o) => load!(o),
        OpCode::XLoad16LeU32Z(o) => load!(o),
        OpCode::XLoad16LeS32Z(o) => load!(o),
        OpCode::XLoad32LeZ(o) => load!(o),
        OpCode::XLoad64LeZ(o) => load!(o),
        OpCode::XLoad16BeU32O32(o) => load!(o),
        OpCode::XLoad16BeS32O32(o) => load!(o),
        OpCode::XLoad32BeO32(o) => load!(o),
        OpCode::XLoad64BeO32(o) => load!(o),
        OpCode::XLoad8U32O64(o) => load!(o),
        OpCode::XLoad8S32O64(o) => load!(o),
        OpCode::XLoad16LeU32O64(o) => load!(o),
        OpCode::XLoad16LeS32O64(o) => load!(o),
        OpCode::XLoad32LeO64(o) => load!(o),
        OpCode::XLoad64LeO64(o) => load!(o),
        OpCode::XLoad32LeS64O32(o) => load!(o),
        OpCode::XLoad32LeS64Z(o) => load!(o),
        OpCode::XLoad32LeS64O64(o) => load!(o),
        OpCode::XLoad32BeS64O32(o) => load!(o),
        OpCode::XStore8O32(o) => store!(o),
        OpCode::XStore16LeO32(o) => store!(o),
        OpCode::XStore32LeO32(o) => store!(o),
        OpCode::XStore64LeO32(o) => store!(o),
        OpCode::XStore8Z(o) => store!(o),
        OpCode::XStore16LeZ(o) => store!(o),
        OpCode::XStore32LeZ(o) => store!(o),
        OpCode::XStore64LeZ(o) => store!(o),
        OpCode::XStore16BeO32(o) => store!(o),
        OpCode::XStore32BeO32(o) => store!(o),
        OpCode::XStore64BeO32(o) => store!(o),
        OpCode::XStore8O64(o) => store!(o),
        OpCode::XStore16LeO64(o) => store!(o),
        OpCode::XStore32LeO64(o) => store!(o),
        OpCode::XStore64LeO64(o) => store!(o),
        _ if transfer::branches(op.opcode()) => {}
        _ => state.registers.fill(Number::unknown()),
    }
    Ok(())
}

fn enqueue(pending: &mut BTreeMap<u32, State>, index: u32, state: State) {
    pending
        .entry(index)
        .and_modify(|previous| previous.join(&state))
        .or_insert(state);
}

pub(super) fn analyze<Ir: Program + ?Sized>(
    bounds: &BoundsPlugin,
    ir: &Ir,
) -> Result<()> {
    if !bounds.guarded {
        return Ok(());
    }
    for record in 0..ir.records() {
        let length = ir.length(record);
        let mut cyclic = false;
        for index in 0..length {
            let Some(op) = ir.at(Site { record, index }) else {
                bail!(
                    InvalidInput,
                    "Bounds program step {} in record {}",
                    index,
                    record
                );
            };
            let targets: Vec<u32> = match op.landings() {
                Landings::None => Vec::new(),
                Landings::One(target) => alloc::vec![target],
                Landings::Table(arms) => {
                    arms.iter().flatten().copied().collect()
                }
            };
            for target in targets {
                if target >= length {
                    bail!(
                        InvalidInput,
                        "Bounds transfer outside record {} at step {}",
                        record,
                        index
                    );
                }
                cyclic |= target <= index;
            }
        }
        // A backward transfer keeps the original dynamic-window path.
        if cyclic || length == 0 {
            continue;
        }
        let mut pending = BTreeMap::from([(0, State::unknown())]);
        while let Some((index, mut state)) = pending.pop_first() {
            let site = Site { record, index };
            let Some(op) = ir.at(site) else {
                bail!(
                    InvalidInput,
                    "Bounds program step {} in record {}",
                    index,
                    record
                );
            };
            if let Some(branch) = branch(op, &state) {
                if let Some(taken) = branch.taken {
                    enqueue(&mut pending, branch.target, taken);
                }
                if let Some(onward) = branch.onward {
                    if index + 1 < length {
                        enqueue(&mut pending, index + 1, onward);
                    }
                }
                continue;
            }
            execute(bounds, &mut state, site, op)?;
            match op.landings() {
                Landings::None => {}
                Landings::One(target) => {
                    enqueue(&mut pending, target, state.clone())
                }
                Landings::Table(arms) => {
                    for target in arms.iter().flatten() {
                        enqueue(&mut pending, *target, state.clone());
                    }
                }
            }
            if matches!(transfer::onward(op.opcode()), Onward::Continues)
                && index + 1 < length
            {
                enqueue(&mut pending, index + 1, state);
            }
        }
    }
    Ok(())
}
