//! Path-sensitive admission of standalone packet-window reads.
//!
//! This is an admission pass apart from any execution engine: it reads zero
//! packet bytes and produces zero guest results. Both outcomes of every
//! conditional are checked. Unsupported transport stops before any native
//! image is returned.

use alloc::{vec, vec::Vec};
use polyasm_format::{
    executable::REGISTER_SET_WIDTH,
    ir::{Program, Site},
    operands::OpCode,
    register::Register,
};
use polytime_core::Result;
use wasm_direct_core::{
    error::{bail, error},
    primitive::{ShortPrimitive, SplitPrimitive},
};

use super::Plan;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Value {
    Scalar,
    Context,
    Start(u32, i64),
    Constant(u64),
    Frame(i64),
    End,
    Range { origin: u32, length: u32 },
}

/// The spill slots a state holds, each a slot number beside the value it
/// keeps.
type Spills = Vec<(u16, Value)>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    registers: [Value; REGISTER_SET_WIDTH],
    spills: Spills,
    grants: Vec<(u32, u32)>,
    memory: Vec<(i64, u32, Value)>,
    frames: Vec<(i64, u32, u32)>,
    calls: Vec<(u32, u32, Spills)>,
}

impl State {
    fn get(&self, register: Register) -> Value {
        self.registers[usize::from(register.number())]
    }

    fn set(&mut self, register: Register, value: Value) {
        self.registers[usize::from(register.number())] = value;
    }
}

/// Record and original PC are both retained; labels are local to a record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Location {
    pub(crate) record: u32,
    pub(crate) pc: u32,
}

#[derive(Debug)]
pub(crate) struct Admission {
    pub(crate) operations: Vec<Location>,
    pub(crate) reads: Vec<Location>,
    linear_reads: Vec<Location>,
}

impl Admission {
    pub(crate) fn establish(plan: &Plan) -> Result<Option<Self>> {
        let has_window = plan.records.iter().any(|&record| {
            (0..plan.bodies.length(record)).any(|index| {
                matches!(
                    plan.bodies.at(Site { record, index }),
                    Some(
                        OpCode::PacketDataStart(_)
                            | OpCode::PacketDataEnd(_)
                            | OpCode::PacketDataRange(_)
                    )
                )
            })
        });
        if !has_window {
            return Ok(None);
        }
        if plan.packet.is_none() {
            bail!(Unsupported, "packet window requires a bound context")
        }
        let record = plan.entry;
        let mut initial = State {
            registers: [Value::Scalar; REGISTER_SET_WIDTH],
            spills: Vec::new(),
            grants: Vec::new(),
            memory: Vec::new(),
            frames: Vec::new(),
            calls: Vec::new(),
        };
        initial.set(Register::R0, Value::Context);
        initial.set(Register::R30, Value::Frame(plan.stack_top.cast_signed()));
        let mut pending = vec![(record, 0, initial)];
        let mut visited = Vec::new();
        let mut admitted = Self {
            operations: Vec::new(),
            reads: Vec::new(),
            linear_reads: Vec::new(),
        };
        while let Some((record, index, mut state)) = pending.pop() {
            if visited.contains(&(record, index, state.clone())) {
                continue;
            }
            // An explicit error, in place of a partial admission, on excessive
            // path demand.
            if visited.len() == 16384 {
                bail!(
                    Unsupported,
                    "packet window admission exceeds 16384 states"
                )
            }
            visited.push((record, index, state.clone()));
            let site = Site { record, index };
            let opcode = plan.bodies.at(site).ok_or_else(|| {
                error!(InvalidData, "packet window control flow leaves record {record} at {index}")
            })?;
            let location = Location {
                record,
                pc: plan.bodies.counter(site).ok_or_else(|| {
                    error!(InvalidData, "packet window instruction has no PC")
                })?,
            };
            // An operator row walks as the `Call1` it executes.
            match ::polyasm_format::operator::as_call(&opcode) {
                OpCode::PacketDataStart(row) => {
                    if state.get(row.context.register) != Value::Context {
                        bail!(
                            InvalidData,
                            "packet window invalid context at {location:?}"
                        )
                    }
                    // A freshly loaded equal boundary starts with zero grants.
                    state.grants.retain(|(origin, _)| *origin != location.pc);
                    state
                        .set(row.answer.register, Value::Start(location.pc, 0));
                    admitted.operations.push(location);
                }
                OpCode::PacketDataEnd(row) => {
                    if state.get(row.context.register) != Value::Context {
                        bail!(
                            InvalidData,
                            "packet window invalid context at {location:?}"
                        )
                    }
                    state.set(row.answer.register, Value::End);
                    admitted.operations.push(location);
                }
                OpCode::PacketDataRange(row) => {
                    let Value::Start(origin, 0) = state.get(row.start.register)
                    else {
                        bail!(
                            InvalidData,
                            "packet window forged start at {location:?}"
                        )
                    };
                    if state.get(row.end.register) != Value::End {
                        bail!(
                            InvalidData,
                            "packet window forged end at {location:?}"
                        )
                    }
                    state.set(
                        row.answer.register,
                        Value::Range {
                            origin,
                            length: row.length,
                        },
                    );
                    admitted.operations.push(location);
                }
                OpCode::Xmov(row) => {
                    state.set(row.into.register, state.get(row.from.register))
                }
                OpCode::XSpill64(row) => {
                    state.spills.retain(|(slot, _)| *slot != row.slot.index);
                    state
                        .spills
                        .push((row.slot.index, state.get(row.value.register)));
                    state.spills.sort_by_key(|(slot, _)| *slot);
                }
                OpCode::XRestore64(row) => {
                    let value = state.spills.iter().find(|(slot, _)| *slot == row.slot.index)
                        .map(|(_, value)| *value).ok_or_else(|| {
                            error!(InvalidData, "packet window uninitialized spill at {location:?}")
                        })?;
                    state.set(row.answer.register, value);
                }
                OpCode::PushFrame(_) => state.push_frame(0, 0)?,
                OpCode::PushFrameSave(row) => state.push_frame(
                    row.extent.map(|n| n.get()).unwrap_or(0),
                    row.preserved,
                )?,
                OpCode::PopFrame(_) => state.pop_frame(0, 0)?,
                OpCode::PopFrameRestore(row) => state.pop_frame(
                    row.extent.map(|n| n.get()).unwrap_or(0),
                    row.preserved,
                )?,
                OpCode::XmovFp(row) => {
                    state.set(row.into.register, state.get(Register::R30));
                }
                OpCode::Xadd64U32(row) => state.set(
                    row.into.register,
                    state.get(row.from.register).add(u64::from(row.immediate)),
                ),
                OpCode::Xadd64(row) => {
                    let a = state.get(row.lhs.register);
                    let b = state.get(row.rhs.register);
                    state.set(
                        row.into.register,
                        match (a, b) {
                            (a, Value::Constant(n))
                            | (Value::Constant(n), a) => a.add(n),
                            _ => Value::Scalar,
                        },
                    );
                }
                OpCode::Xmadd64(row) => {
                    let value = match (
                        state.get(row.lhs.register),
                        state.get(row.rhs.register),
                    ) {
                        (Value::Constant(a), Value::Constant(b)) => state
                            .get(row.addend.register)
                            .add(a.wrapping_mul(b)),
                        _ => Value::Scalar,
                    };
                    state.set(row.into.register, value);
                }
                OpCode::XStore64LeO64(row) => state.store(
                    row.base.register,
                    row.displacement,
                    8,
                    state.get(row.value.register),
                    plan,
                )?,
                OpCode::XStore32LeO64(row) => state.store(
                    row.base.register,
                    row.displacement,
                    4,
                    state.get(row.value.register).narrow(32),
                    plan,
                )?,
                OpCode::XStore16LeO64(row) => state.store(
                    row.base.register,
                    row.displacement,
                    2,
                    state.get(row.value.register).narrow(16),
                    plan,
                )?,
                OpCode::XStore8O64(row) => state.store(
                    row.base.register,
                    row.displacement,
                    1,
                    state.get(row.value.register).narrow(8),
                    plan,
                )?,
                OpCode::XLoad8U32O64(row) => {
                    let v = admitted.load(
                        &state,
                        row.base.register,
                        row.displacement,
                        1,
                        location,
                        plan,
                    )?;
                    state.set(row.value.register, v);
                }
                OpCode::XLoad16LeU32O64(row) => {
                    let v = admitted.load(
                        &state,
                        row.base.register,
                        row.displacement,
                        2,
                        location,
                        plan,
                    )?;
                    state.set(row.value.register, v);
                }
                OpCode::XLoad32LeO64(row) => {
                    let v = admitted.load(
                        &state,
                        row.base.register,
                        row.displacement,
                        4,
                        location,
                        plan,
                    )?;
                    state.set(row.value.register, v);
                }
                OpCode::XLoad64LeO64(row) => {
                    let v = admitted.load(
                        &state,
                        row.base.register,
                        row.displacement,
                        8,
                        location,
                        plan,
                    )?;
                    state.set(row.value.register, v);
                }
                OpCode::Xconst8(row) => state.set(
                    row.into.register,
                    Value::Constant(i64::from(row.immediate).cast_unsigned()),
                ),
                OpCode::Xconst16(row) => state.set(
                    row.into.register,
                    Value::Constant(i64::from(row.immediate).cast_unsigned()),
                ),
                OpCode::Xconst32(row) => state.set(
                    row.into.register,
                    Value::Constant(u64::from(row.immediate.cast_unsigned())),
                ),
                OpCode::Xconst64(row) => state.set(
                    row.into.register,
                    Value::Constant(row.immediate.cast_unsigned()),
                ),
                OpCode::Xzero(row) => {
                    state.set(row.into.register, Value::Constant(0))
                }
                OpCode::Xone(row) => {
                    state.set(row.into.register, Value::Constant(1))
                }
                OpCode::XBand64(row) => {
                    state.set(row.into.register, Value::Scalar)
                }
                OpCode::Zext8(row) => state.set(
                    row.into.register,
                    state.get(row.from.register).narrow(8),
                ),
                OpCode::Zext16(row) => state.set(
                    row.into.register,
                    state.get(row.from.register).narrow(16),
                ),
                OpCode::Xshl32U6(row) => state.set(
                    row.into.register,
                    state.get(row.from.register).unary(|n| {
                        u64::from(n.low_half().wrapping_shl(u32::from(row.by)))
                    }),
                ),
                OpCode::Xshr32UU6(row) => state.set(
                    row.into.register,
                    state.get(row.from.register).unary(|n| {
                        u64::from(n.low_half().wrapping_shr(u32::from(row.by)))
                    }),
                ),
                OpCode::Xshl64U6(row) => state.set(
                    row.into.register,
                    state
                        .get(row.from.register)
                        .unary(|n| n.wrapping_shl(u32::from(row.by))),
                ),
                OpCode::Xshr64UU6(row) => state.set(
                    row.into.register,
                    state
                        .get(row.from.register)
                        .unary(|n| n.wrapping_shr(u32::from(row.by))),
                ),
                OpCode::Bswap16(row) => state.set(
                    row.into.register,
                    state.get(row.from.register).unary(|n| {
                        u64::from(n.low_half().low_half().swap_bytes())
                    }),
                ),
                OpCode::Bswap32(row) => state.set(
                    row.into.register,
                    state
                        .get(row.from.register)
                        .unary(|n| u64::from(n.low_half().swap_bytes())),
                ),
                OpCode::XBor32(row) => state.set(
                    row.into.register,
                    Value::binary(
                        state.get(row.lhs.register),
                        state.get(row.rhs.register),
                        |a, b| u64::from((a | b).low_half()),
                    ),
                ),
                OpCode::Xeq32(row) => state.set(
                    row.into.register,
                    Value::binary(
                        state.get(row.lhs.register).narrow(32),
                        state.get(row.rhs.register).narrow(32),
                        |a, b| u64::from(a == b),
                    ),
                ),
                OpCode::Xeq64(row) => state.set(
                    row.into.register,
                    Value::equal(
                        state.get(row.lhs.register),
                        state.get(row.rhs.register),
                    ),
                ),
                OpCode::Xult64(row) => state.set(
                    row.into.register,
                    Value::binary(
                        state.get(row.lhs.register),
                        state.get(row.rhs.register),
                        |a, b| u64::from(a < b),
                    ),
                ),
                OpCode::XSelect32(row) => {
                    for (truth, mut branch) in
                        state.outcomes(state.get(row.condition.register))
                    {
                        branch.set(
                            row.into.register,
                            state
                                .get(if truth {
                                    row.if_true.register
                                } else {
                                    row.if_false.register
                                })
                                .narrow(32),
                        );
                        pending.push((record, index + 1, branch));
                    }
                    continue;
                }
                OpCode::XSelect64(row) => {
                    for (truth, mut branch) in
                        state.outcomes(state.get(row.condition.register))
                    {
                        branch.set(
                            row.into.register,
                            state.get(if truth {
                                row.if_true.register
                            } else {
                                row.if_false.register
                            }),
                        );
                        pending.push((record, index + 1, branch));
                    }
                    continue;
                }
                OpCode::BrIfNot(row) => {
                    for (truth, branch) in
                        state.outcomes(state.get(row.condition.register))
                    {
                        pending.push((
                            record,
                            if truth { index + 1 } else { row.target },
                            branch,
                        ));
                    }
                    continue;
                }
                OpCode::BrIf(row) => {
                    for (truth, branch) in
                        state.outcomes(state.get(row.condition.register))
                    {
                        pending.push((
                            record,
                            if truth { row.target } else { index + 1 },
                            branch,
                        ));
                    }
                    continue;
                }
                OpCode::BrIfXugteq64U8(row) => {
                    let c = state
                        .get(row.lhs.register)
                        .unary(|n| u64::from(n >= u64::from(row.rhs)));
                    for (truth, branch) in state.outcomes(c) {
                        pending.push((
                            record,
                            if truth { row.target } else { index + 1 },
                            branch,
                        ));
                    }
                    continue;
                }
                OpCode::BrIfXeq64I8(row) => {
                    let c = state.get(row.lhs.register).unary(|n| {
                        u64::from(n == i64::from(row.rhs).cast_unsigned())
                    });
                    for (truth, branch) in state.outcomes(c) {
                        pending.push((
                            record,
                            if truth { row.target } else { index + 1 },
                            branch,
                        ));
                    }
                    continue;
                }
                OpCode::BrIfXugt64U32(row) => {
                    let c = state
                        .get(row.lhs.register)
                        .unary(|n| u64::from(n > u64::from(row.rhs)));
                    for (truth, branch) in state.outcomes(c) {
                        pending.push((
                            record,
                            if truth { row.target } else { index + 1 },
                            branch,
                        ));
                    }
                    continue;
                }
                OpCode::BrIfXult32U8(row) => {
                    let c = state
                        .get(row.lhs.register)
                        .narrow(32)
                        .unary(|n| u64::from(n < u64::from(row.rhs)));
                    for (truth, branch) in state.outcomes(c) {
                        pending.push((
                            record,
                            if truth { row.target } else { index + 1 },
                            branch,
                        ));
                    }
                    continue;
                }
                OpCode::BrIfXulteq64(row) => {
                    let c = Value::binary(
                        state.get(row.lhs.register),
                        state.get(row.rhs.register),
                        |a, b| u64::from(a <= b),
                    );
                    for (truth, branch) in state.outcomes(c) {
                        pending.push((
                            record,
                            if truth { row.target } else { index + 1 },
                            branch,
                        ));
                    }
                    continue;
                }
                OpCode::BrIfXult64(row) => {
                    let c = Value::binary(
                        state.get(row.lhs.register),
                        state.get(row.rhs.register),
                        |a, b| u64::from(a < b),
                    );
                    for (truth, branch) in state.outcomes(c) {
                        pending.push((
                            record,
                            if truth { row.target } else { index + 1 },
                            branch,
                        ));
                    }
                    continue;
                }
                OpCode::BrTable32(row) => {
                    if let Value::Constant(n) = state.get(row.index.register) {
                        let target = row
                            .arms
                            .get(n.low_half().to_usize())
                            .or_else(|| row.arms.last())
                            .ok_or_else(|| {
                                error!(
                                    InvalidData,
                                    "packet window empty branch table"
                                )
                            })?;
                        pending.push((
                            record,
                            target.unwrap_or(index + 1),
                            state,
                        ));
                    } else {
                        for target in row.arms {
                            pending.push((
                                record,
                                target.unwrap_or(index + 1),
                                state.clone(),
                            ));
                        }
                    }
                    continue;
                }
                OpCode::Call4(row) => {
                    state.call(
                        record,
                        index + 1,
                        &[
                            row.argument0.register,
                            row.argument1.register,
                            row.argument2.register,
                            row.argument3.register,
                        ],
                    )?;
                    pending.push((row.record, 0, state));
                    continue;
                }
                OpCode::Xsub64(row) => state.set(
                    row.into.register,
                    Value::binary(
                        state.get(row.lhs.register),
                        state.get(row.rhs.register),
                        |a, b| a.wrapping_sub(b),
                    ),
                ),
                OpCode::Xsub32U8(row) => state.set(
                    row.into.register,
                    state.get(row.from.register).unary(|n| {
                        u64::from(
                            n.low_half().wrapping_sub(u32::from(row.immediate)),
                        )
                    }),
                ),
                OpCode::Jump(row) => {
                    pending.push((record, row.target, state));
                    continue;
                }
                OpCode::Call(row) => {
                    state.call(record, index + 1, &[])?;
                    pending.push((row.record, 0, state));
                    continue;
                }
                OpCode::Call1(row) => {
                    state.call(record, index + 1, &[row.argument0.register])?;
                    pending.push((row.record, 0, state));
                    continue;
                }
                OpCode::Call2(row) => {
                    state.call(
                        record,
                        index + 1,
                        &[row.argument0.register, row.argument1.register],
                    )?;
                    pending.push((row.record, 0, state));
                    continue;
                }
                OpCode::Call3(row) => {
                    state.call(
                        record,
                        index + 1,
                        &[
                            row.argument0.register,
                            row.argument1.register,
                            row.argument2.register,
                        ],
                    )?;
                    pending.push((row.record, 0, state));
                    continue;
                }
                OpCode::Ret(_) => {
                    if let Some((caller, resume, spills)) = state.calls.pop() {
                        state.spills = spills;
                        pending.push((caller, resume, state));
                    }
                    continue;
                }
                OpCode::Trap(_) => continue,
                OpCode::Nop(_) => (),
                _ => bail!(
                    Unsupported,
                    "packet window transport requires an admission for {:?} at {location:?}",
                    opcode.opcode()
                ),
            }
            pending.push((record, index + 1, state));
        }
        Ok(Some(admitted))
    }
}

impl Value {
    fn add(self, n: u64) -> Self {
        match self {
            Self::Constant(a) => Self::Constant(a.wrapping_add(n)),
            Self::Frame(a) => a
                .checked_add(n.cast_signed())
                .map(Self::Frame)
                .unwrap_or(Self::Scalar),
            Self::Start(origin, a) => a
                .checked_add(n.cast_signed())
                .map(|offset| Self::Start(origin, offset))
                .unwrap_or(Self::Scalar),
            _ => Self::Scalar,
        }
    }

    fn narrow(self, bits: u32) -> Self {
        match self {
            Self::Constant(n) => Self::Constant(n & (u64::MAX >> (64 - bits))),
            Self::Range { .. } => self,
            _ => Self::Scalar,
        }
    }

    fn unary(self, f: impl FnOnce(u64) -> u64) -> Self {
        if let Self::Constant(n) = self {
            Self::Constant(f(n))
        } else {
            Self::Scalar
        }
    }

    fn binary(a: Self, b: Self, f: impl FnOnce(u64, u64) -> u64) -> Self {
        match (a, b) {
            (Self::Constant(a), Self::Constant(b)) => Self::Constant(f(a, b)),
            _ => Self::Scalar,
        }
    }

    fn equal(a: Self, b: Self) -> Self {
        match (a, b) {
            (Self::Start(_, 0), Self::Constant(0))
            | (Self::Constant(0), Self::Start(_, 0)) => Self::Constant(0),
            _ => Self::binary(a, b, |a, b| u64::from(a == b)),
        }
    }
}
impl State {
    fn outcomes(&self, condition: Value) -> Vec<(bool, Self)> {
        if let Value::Constant(n) = condition {
            return vec![(n != 0, self.clone())];
        }
        let mut yes = self.clone();
        let mut no = self.clone();
        if let Value::Range { origin, length } = condition {
            yes.grants.retain(|(prior, _)| *prior != origin);
            yes.grants.push((origin, length));
            yes.grants.sort_unstable();
            for value in &mut yes.registers {
                if *value == condition {
                    *value = Value::Constant(1)
                }
            }
            for value in &mut no.registers {
                if *value == condition {
                    *value = Value::Constant(0)
                }
            }
        }
        vec![(false, no), (true, yes)]
    }

    fn call(
        &mut self,
        record: u32,
        resume: u32,
        args: &[Register],
    ) -> Result<()> {
        if self.calls.len() >= 64 {
            bail!(Unsupported, "packet window call depth exceeds 64")
        }
        let values: Vec<_> = args.iter().map(|r| self.get(*r)).collect();
        self.calls
            .push((record, resume, core::mem::take(&mut self.spills)));
        for (i, v) in values.into_iter().enumerate() {
            self.registers[i] = v;
        }
        Ok(())
    }

    fn push_frame(&mut self, extent: u32, mask: u32) -> Result<()> {
        let Value::Frame(fp) = self.get(Register::R30) else {
            bail!(InvalidData, "packet window invalid stack pointer")
        };
        let sp = fp
            .checked_sub(i64::from(extent))
            .filter(|p| *p >= 0)
            .ok_or_else(|| {
                error!(InvalidData, "packet window frame underflow")
            })?;
        if !polyasm_format::saved::preservable(mask) {
            bail!(InvalidData, "packet window invalid saved mask")
        }
        let mut ordinal = 0;
        for bit in 0..32 {
            if mask & (1 << bit) != 0 {
                let r = polyasm_format::saved::named(bit).unwrap();
                let at = fp + polyasm_format::saved::slot(ordinal).unwrap();
                ordinal += 1;
                if at < sp {
                    bail!(
                        InvalidData,
                        "packet window saved register outside frame"
                    )
                }
                self.write(at, 8, self.get(r));
            }
        }
        self.frames.push((fp, extent, mask));
        self.set(Register::R30, Value::Frame(sp));
        Ok(())
    }

    fn pop_frame(&mut self, extent: u32, mask: u32) -> Result<()> {
        let (fp, opened, saved) = self.frames.pop().ok_or_else(|| {
            error!(InvalidData, "packet window frame underflow")
        })?;
        if extent != opened || mask != saved {
            bail!(InvalidData, "packet window mismatched frame restore")
        }
        if self.get(Register::R30) != Value::Frame(fp - i64::from(extent)) {
            bail!(
                InvalidData,
                "packet window changed stack pointer at restore"
            )
        }
        let mut ordinal = 0;
        for bit in 0..32 {
            if mask & (1 << bit) != 0 {
                let r = polyasm_format::saved::named(bit).unwrap();
                let at = fp + polyasm_format::saved::slot(ordinal).unwrap();
                ordinal += 1;
                let v = self.read(at, 8)?;
                self.set(r, v);
            }
        }
        self.memory.retain(|(at, _, _)| *at >= fp);
        self.set(Register::R30, Value::Frame(fp));
        Ok(())
    }

    fn write(&mut self, at: i64, width: u32, value: Value) {
        // Every overlap invalidates the entire former token, even a one-byte
        // store. Keep the untouched bytes initialized, but discard
        // their provenance: reassembling a partially overwritten
        // pointer must yield only a scalar.
        let end = at + i64::from(width);
        let mut remnants = Vec::new();
        for &(old, n, _) in &self.memory {
            let old_end = old + i64::from(n);
            if old < end && at < old_end {
                if old < at {
                    remnants.push((
                        old,
                        (at - old).cast_unsigned().low_half(),
                        Value::Scalar,
                    ));
                }
                if end < old_end {
                    remnants.push((
                        end,
                        (old_end - end).cast_unsigned().low_half(),
                        Value::Scalar,
                    ));
                }
            }
        }
        self.memory.retain(|(old, n, _)| {
            *old + i64::from(*n) <= at || at + i64::from(width) <= *old
        });
        self.memory.extend(remnants);
        self.memory.push((at, width, value));
        self.memory.sort_by_key(|(at, _, _)| *at);
    }

    fn read(&self, at: i64, width: u32) -> Result<Value> {
        if let Some((_, _, v)) =
            self.memory.iter().find(|(p, n, _)| *p == at && *n == width)
        {
            return Ok(*v);
        }
        // Partial or assembled reads carry scalar bytes alone, and a pointer
        // token stays whole.
        for p in at..at + i64::from(width) {
            if !self
                .memory
                .iter()
                .any(|(a, n, _)| *a <= p && p < *a + i64::from(*n))
            {
                bail!(
                    InvalidData,
                    "packet window uninitialized frame read at {at} width {width}"
                )
            }
        }
        Ok(Value::Scalar)
    }

    fn address(
        &self,
        base: Register,
        displacement: i32,
        width: u32,
        plan: &Plan,
    ) -> Result<i64> {
        let Value::Frame(base) = self.get(base) else {
            bail!(InvalidData, "packet window unproven frame address")
        };
        let at =
            base.checked_add(i64::from(displacement)).ok_or_else(|| {
                error!(InvalidData, "packet window frame address overflow")
            })?;
        let Value::Frame(sp) = self.get(Register::R30) else {
            bail!(InvalidData, "packet window invalid stack pointer")
        };
        if at < sp
            || at < plan.stack_bottom.cast_signed()
            || at
                .checked_add(i64::from(width))
                .is_none_or(|end| end > plan.stack_top.cast_signed())
        {
            bail!(
                InvalidData,
                "packet window frame access outside allocated memory at {at} width {width}"
            )
        }
        Ok(at)
    }

    fn store(
        &mut self,
        base: Register,
        displacement: i32,
        width: u32,
        value: Value,
        plan: &Plan,
    ) -> Result<()> {
        let at = self.address(base, displacement, width, plan)?;
        self.write(at, width, value);
        Ok(())
    }
}
impl Admission {
    fn load(
        &mut self,
        state: &State,
        base: Register,
        displacement: i32,
        width: u32,
        location: Location,
        plan: &Plan,
    ) -> Result<Value> {
        if let Value::Start(origin, offset) = state.get(base) {
            let at = offset.checked_add(i64::from(displacement)).ok_or_else(
                || error!(InvalidData, "packet window read offset overflow"),
            )?;
            if !state.grants.iter().any(|&(source, length)| {
                source == origin
                    && at >= 0
                    && at
                        .checked_add(i64::from(width))
                        .is_some_and(|end| end <= i64::from(length))
            }) {
                bail!(
                    InvalidData,
                    "packet window read lacks a true-path prefix at {location:?}"
                )
            }
            if self.linear_reads.contains(&location) {
                bail!(
                    Unsupported,
                    "packet window mixed linear and packet read at {location:?}"
                )
            }
            if !self.reads.contains(&location) {
                self.reads.push(location)
            }
            Ok(Value::Scalar)
        } else {
            if self.reads.contains(&location) {
                bail!(
                    Unsupported,
                    "packet window mixed packet and linear read at {location:?}"
                )
            }
            let at = state.address(base, displacement, width, plan)?;
            if !self.linear_reads.contains(&location) {
                self.linear_reads.push(location)
            }
            state.read(at, width)
        }
    }
}
