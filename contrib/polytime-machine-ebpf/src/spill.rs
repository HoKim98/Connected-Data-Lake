//! Invocation-private native stack placement and definite initialization.
//!
//! Admission runs after instruction relocations, before a record is exposed
//! for execution. The emitted instructions are already fixed full-width
//! native stores or loads; this pass assigns only their aligned offsets.
//! Guest stack accesses and call argument staging occupy the upper extent.
//! Private slots follow that complete extent. The bottom 64 bytes remain
//! available to Linux skb instruction preservation.

use ::polyasm_format::spill::Slot;
use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

use crate::{Insn, Opened, Relocation};

const PRIVATE_SLOTS: usize = 56;
const STACK_WORDS: usize = 64;

pub(crate) struct Resolving<'a> {
    pub code: &'a mut [Insn],
    pub spills: &'a [Option<Slot>],
    pub restores: &'a [Option<Slot>],
    pub addresses: &'a [bool],
    pub frame_peak: u32,
    pub ceiling: u32,
    pub protect_borrowed: bool,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
enum Address {
    #[default]
    Other,
    Constant(i16),
    Borrowed(i16),
    // The borrowed alternative retains its exact displacement; the other
    // alternative is a scalar whose access is checked by the native verifier.
    MaybeBorrowed(i16),
    Stack(i16),
    UnknownBorrowed,
    UnknownStack,
}

impl Address {
    fn constant(value: i64) -> Self {
        i16::try_from(value)
            .map(Self::Constant)
            .unwrap_or(Self::Other)
    }

    fn join(self, incoming: Self) -> Self {
        if self == incoming {
            self
        } else if let Some(offset) = match (self, incoming) {
            (
                Self::Borrowed(offset) | Self::MaybeBorrowed(offset),
                Self::Other | Self::Constant(_),
            )
            | (
                Self::Other | Self::Constant(_),
                Self::Borrowed(offset) | Self::MaybeBorrowed(offset),
            ) => Some(offset),
            (
                Self::Borrowed(left) | Self::MaybeBorrowed(left),
                Self::Borrowed(right) | Self::MaybeBorrowed(right),
            ) if left == right => Some(left),
            _ => None,
        } {
            Self::MaybeBorrowed(offset)
        } else if matches!(self, Self::Other | Self::Constant(_))
            && matches!(incoming, Self::Other | Self::Constant(_))
        {
            Self::Other
        } else if matches!(
            self,
            Self::Other
                | Self::Constant(_)
                | Self::Borrowed(_)
                | Self::MaybeBorrowed(_)
                | Self::UnknownBorrowed
        ) && matches!(
            incoming,
            Self::Other
                | Self::Constant(_)
                | Self::Borrowed(_)
                | Self::MaybeBorrowed(_)
                | Self::UnknownBorrowed
        ) {
            Self::UnknownBorrowed
        } else {
            Self::UnknownStack
        }
    }

    fn adjusted(self, displacement: i64) -> Self {
        match self {
            Self::Constant(value) => {
                Self::constant(i64::from(value).wrapping_add(displacement))
            }
            Self::Borrowed(offset) => i64::from(offset)
                .checked_add(displacement)
                .and_then(|value| i16::try_from(value).ok())
                .map(Self::Borrowed)
                .unwrap_or(Self::UnknownBorrowed),
            Self::MaybeBorrowed(offset) => i64::from(offset)
                .checked_add(displacement)
                .and_then(|value| i16::try_from(value).ok())
                .map(Self::MaybeBorrowed)
                .unwrap_or(Self::UnknownBorrowed),
            Self::Stack(offset) => i64::from(offset)
                .checked_add(displacement)
                .and_then(|value| i16::try_from(value).ok())
                .map(Self::Stack)
                .unwrap_or(Self::UnknownStack),
            other => other,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct State {
    initialized: u64,
    registers: [Address; 11],
    guest: [Address; STACK_WORDS],
    private: [Address; PRIVATE_SLOTS],
}

impl State {
    const ENTRY: Self = {
        let mut registers = [Address::Borrowed(0); 11];
        registers[0] = Address::Other;
        registers[10] = Address::Stack(0);
        Self {
            initialized: 0,
            registers,
            guest: [Address::Other; STACK_WORDS],
            private: [Address::Other; PRIVATE_SLOTS],
        }
    };

    fn join(&mut self, incoming: Self) {
        self.initialized &= incoming.initialized;
        for (held, value) in self.registers.iter_mut().zip(incoming.registers) {
            *held = held.join(value);
        }
        for (held, value) in self.guest.iter_mut().zip(incoming.guest) {
            *held = held.join(value);
        }
        for (held, value) in self.private.iter_mut().zip(incoming.private) {
            *held = held.join(value);
        }
    }
}

struct Arrival<'a> {
    states: &'a mut [Option<State>],
    destination: usize,
    state: State,
}

struct Following<'a> {
    code: &'a [Insn],
    index: usize,
}

fn next_steps(following: Following<'_>) -> Result<[Option<usize>; 2]> {
    let Following { code, index } = following;
    let instruction = code[index];
    let operation = instruction.opcode & 0xf0;
    let jump = matches!(instruction.opcode & 7, 5 | 6);
    if jump && operation == 0x90 {
        return Ok([None; 2]);
    }
    let mut next = [(index + 1 < code.len()).then_some(index + 1), None];
    if jump && operation != 0x80 {
        let displacement = if instruction.opcode == 0x06 {
            i64::from(instruction.immediate)
        } else {
            i64::from(instruction.offset)
        };
        let destination = usize::try_from(index as i64 + 1 + displacement)
            .ok()
            .filter(|destination| *destination < code.len())
            .ok_or_else(|| {
                error!(InvalidInput, "private storage branch leaves its record")
            })?;
        next[1] = Some(destination);
        if operation == 0 {
            next[0] = None;
        }
    }
    Ok(next)
}

struct Packing<'a> {
    stored: &'a [Option<usize>],
    restored: &'a [Option<usize>],
    successors: &'a [[Option<usize>; 2]],
    count: usize,
}

/// Reuse an inaccessible word only after its previous value is dead on
/// every outgoing path. Semantic slot identities and initialization proofs
/// stay separate; only the final native displacements share storage.
fn pack<const STEPS: usize>(packing: Packing<'_>) -> ([u8; PRIVATE_SLOTS], u8) {
    let Packing {
        stored,
        restored,
        successors,
        count,
    } = packing;
    if stored.iter().chain(restored).all(Option::is_none) {
        return ([0; PRIVATE_SLOTS], 0);
    }
    let mut live = [0_u64; STEPS];
    let mut conflicts = [0_u64; PRIVATE_SLOTS];
    loop {
        let mut changed = false;
        for index in (0..stored.len()).rev() {
            let mut before = successors[index]
                .iter()
                .flatten()
                .fold(0_u64, |held, next| held | live[*next]);
            if let Some(slot) = stored[index] {
                let others = before & !(1_u64 << slot);
                conflicts[slot] |= others;
                for (other, conflict) in
                    conflicts.iter_mut().enumerate().take(count)
                {
                    if others & (1_u64 << other) != 0 {
                        *conflict |= 1_u64 << slot;
                    }
                }
                before &= !(1_u64 << slot);
            }
            if let Some(slot) = restored[index] {
                before |= 1_u64 << slot;
            }
            changed |= live[index] != before;
            live[index] = before;
        }
        if !changed {
            break;
        }
    }
    let mut colors = [u8::MAX; PRIVATE_SLOTS];
    let mut words = 0;
    for _ in 0..count {
        let slot = (0..count)
            .filter(|slot| colors[*slot] == u8::MAX)
            .max_by_key(|slot| conflicts[*slot].count_ones())
            .unwrap();
        let mut unavailable = 0_u64;
        for (other, color) in colors.iter().enumerate().take(count) {
            if conflicts[slot] & (1_u64 << other) != 0 && *color != u8::MAX {
                unavailable |= 1_u64 << color;
            }
        }
        let color = unavailable.trailing_ones() as u8;
        colors[slot] = color;
        words = words.max(color + 1);
    }
    (colors, words)
}

fn arrive(arrival: Arrival<'_>) -> Result<bool> {
    let destination =
        arrival.states.get_mut(arrival.destination).ok_or_else(|| {
            error!(
                InvalidInput,
                "private storage control flow leaves its record"
            )
        })?;
    let before = *destination;
    match destination {
        Some(state) => state.join(arrival.state),
        None => *destination = Some(arrival.state),
    }
    Ok(before != *destination)
}

struct Accessing<'a> {
    instruction: Insn,
    state: &'a mut State,
    peak: &'a mut u32,
}

fn access(accessing: Accessing<'_>) -> Result<()> {
    let Accessing {
        instruction,
        state,
        peak,
    } = accessing;
    let destination = usize::from(instruction.destination());
    let source = usize::from(instruction.source());
    let load = instruction.opcode & 7 == 1;
    let base = if load { source } else { destination };
    let width = match instruction.opcode & 0x18 {
        0 => 4,
        8 => 2,
        16 => 1,
        _ => 8,
    };
    if !load && width == 8 && instruction.opcode & 7 == 3 {
        match state.registers[source] {
            Address::Stack(offset) => {
                // An addressable guest object may itself hold an address.
                // Reserve every escaping local boundary before placing the
                // inaccessible slots below it.
                *peak = (*peak).max(u32::from(offset.unsigned_abs()));
            }
            Address::Borrowed(offset) | Address::MaybeBorrowed(offset)
                if offset < 0 =>
            {
                bail!(
                    Unsupported,
                    "a stored pointer precedes its borrowed guest object"
                )
            }
            Address::UnknownStack | Address::UnknownBorrowed => {
                bail!(
                    Unsupported,
                    "private storage requires a bounded escaping guest pointer"
                )
            }
            _ => {}
        }
    }
    match state.registers[base].adjusted(i64::from(instruction.offset)) {
        Address::Other | Address::Constant(_) => {
            if load {
                state.registers[destination] = Address::Other;
            }
        }
        Address::UnknownStack => {
            bail!(
                Unsupported,
                "private storage requires a statically bounded guest stack address"
            )
        }
        Address::UnknownBorrowed => {
            bail!(
                Unsupported,
                "private storage requires a bounded displacement from a borrowed pointer"
            )
        }
        Address::Borrowed(offset) | Address::MaybeBorrowed(offset) => {
            if offset < 0 {
                bail!(
                    Unsupported,
                    "a borrowed pointer access could precede its caller-owned guest object"
                )
            }
            if load {
                state.registers[destination] = if width == 8 {
                    Address::Borrowed(0)
                } else {
                    Address::Other
                };
            }
        }
        Address::Stack(offset) => {
            if i32::from(offset) < -448 || i32::from(offset) + width > 0 {
                bail!(
                    Unsupported,
                    "a guest access exceeds the stack extent available beside private storage"
                )
            }
            *peak = (*peak).max(u32::from(offset.unsigned_abs()));
            let word = usize::from(offset.unsigned_abs().saturating_sub(1)) / 8;
            if width == 8 && offset % 8 == 0 {
                if load {
                    state.registers[destination] = state.guest[word];
                } else if instruction.opcode == 0x7b {
                    state.guest[word] = state.registers[source];
                } else {
                    state.guest[word] = Address::Other;
                }
            } else if load {
                state.registers[destination] = Address::Other;
            } else {
                // A partial overwrite never retains a pointer identity.
                state.guest[word] = Address::Other;
            }
        }
    }
    Ok(())
}

struct Advancing<'a> {
    instruction: Insn,
    state: &'a mut State,
    peak: &'a mut u32,
}

fn advance(advancing: Advancing<'_>) -> Result<()> {
    let Advancing {
        instruction,
        state,
        peak,
    } = advancing;
    let destination = usize::from(instruction.destination());
    let source = usize::from(instruction.source());
    if destination >= state.registers.len() || source >= state.registers.len() {
        bail!(
            InvalidInput,
            "native storage analysis encountered a non-native register"
        )
    }
    match instruction.opcode & 7 {
        0 if instruction.opcode == 0 => {}
        0 => state.registers[destination] = Address::Other,
        1..=3 => access(Accessing {
            instruction,
            state,
            peak,
        })?,
        4 | 7 => {
            let value = match instruction.opcode {
                0xbf => state.registers[source],
                0xb7 => Address::constant(i64::from(instruction.immediate)),
                0xb4 => {
                    Address::constant(i64::from(instruction.immediate as u32))
                }
                0x07 => state.registers[destination]
                    .adjusted(i64::from(instruction.immediate)),
                0x17 => state.registers[destination]
                    .adjusted(-i64::from(instruction.immediate)),
                0x0f | 0x1f
                    if matches!(
                        state.registers[source],
                        Address::Constant(_)
                    ) =>
                {
                    let Address::Constant(value) = state.registers[source]
                    else {
                        unreachable!()
                    };
                    let displacement = i64::from(value);
                    state.registers[destination].adjusted(
                        if instruction.opcode == 0x1f {
                            -displacement
                        } else {
                            displacement
                        },
                    )
                }
                0x0f if matches!(
                    state.registers[destination],
                    Address::Constant(_)
                ) =>
                {
                    let Address::Constant(offset) =
                        state.registers[destination]
                    else {
                        unreachable!()
                    };
                    state.registers[source].adjusted(i64::from(offset))
                }
                0x24 | 0x27 | 0x2c | 0x2f
                    if matches!(
                        state.registers[destination],
                        Address::Constant(_)
                    ) && (instruction.opcode & 8 == 0
                        || matches!(
                            state.registers[source],
                            Address::Constant(_)
                        )) =>
                {
                    let Address::Constant(left) = state.registers[destination]
                    else {
                        unreachable!()
                    };
                    let right = if instruction.opcode & 8 == 0 {
                        i64::from(instruction.immediate)
                    } else {
                        let Address::Constant(right) = state.registers[source]
                        else {
                            unreachable!()
                        };
                        i64::from(right)
                    };
                    let product = i64::from(left).wrapping_mul(right);
                    Address::constant(if instruction.opcode & 7 == 4 {
                        i64::from(product as u32)
                    } else {
                        product
                    })
                }
                _ if instruction.opcode & 0xf0 == 0xb0 => Address::Other,
                _ => {
                    let held = state.registers[destination];
                    let incoming = if instruction.opcode & 8 != 0 {
                        state.registers[source]
                    } else {
                        Address::Other
                    };
                    if matches!(held, Address::Other | Address::Constant(_))
                        && matches!(
                            incoming,
                            Address::Other | Address::Constant(_)
                        )
                    {
                        Address::Other
                    } else if matches!(
                        held,
                        Address::Other
                            | Address::Constant(_)
                            | Address::Borrowed(_)
                            | Address::MaybeBorrowed(_)
                            | Address::UnknownBorrowed
                    ) && matches!(
                        incoming,
                        Address::Other
                            | Address::Constant(_)
                            | Address::Borrowed(_)
                            | Address::MaybeBorrowed(_)
                            | Address::UnknownBorrowed
                    ) {
                        Address::UnknownBorrowed
                    } else {
                        Address::UnknownStack
                    }
                }
            };
            state.registers[destination] = value;
        }
        5 | 6 if instruction.opcode & 0xf0 == 0x80 => {
            for argument in &state.registers[1..6] {
                match argument {
                    Address::Stack(offset) => {
                        *peak = (*peak).max(u32::from(offset.unsigned_abs()))
                    }
                    Address::Borrowed(offset)
                    | Address::MaybeBorrowed(offset)
                        if *offset < 0 =>
                    {
                        bail!(
                            Unsupported,
                            "a call passes a pointer preceding its borrowed guest object"
                        )
                    }
                    Address::UnknownStack | Address::UnknownBorrowed => bail!(
                        Unsupported,
                        "private storage requires bounded pointer arguments"
                    ),
                    _ => {}
                }
            }
            let returned = if state.registers[1..10].iter().any(|address| {
                matches!(address, Address::Stack(_) | Address::UnknownStack)
            }) {
                Address::UnknownStack
            } else {
                Address::Other
            };
            state.registers[..6].fill(Address::Other);
            state.registers[0] = returned;
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn resolve<const STEPS: usize>(
    resolving: Resolving<'_>,
) -> Result<u32> {
    let Resolving {
        code,
        spills,
        restores,
        addresses,
        mut frame_peak,
        ceiling,
        protect_borrowed,
    } = resolving;
    if !protect_borrowed && !spills.iter().chain(restores).any(Option::is_some)
    {
        return Ok(frame_peak);
    }
    let mut names = [None; PRIVATE_SLOTS];
    let mut count = 0;
    for slot in spills.iter().chain(restores).flatten().copied() {
        if names[..count].contains(&Some(slot)) {
            continue;
        }
        let named = names.get_mut(count).ok_or_else(|| {
            error!(
                Unsupported,
                "private slots exceed Linux's available native stack"
            )
        })?;
        *named = Some(slot);
        count += 1;
    }
    let mut stored = [None; STEPS];
    let mut restored = [None; STEPS];
    for (index, (spill, restore)) in spills.iter().zip(restores).enumerate() {
        stored[index] = spill
            .and_then(|slot| names.iter().position(|name| *name == Some(slot)));
        restored[index] = restore
            .and_then(|slot| names.iter().position(|name| *name == Some(slot)));
    }
    let mut successors = [[None; 2]; STEPS];
    let mut states = [None; STEPS];
    states[0] = Some(State::ENTRY);
    loop {
        let mut changed = false;
        for index in 0..code.len() {
            let Some(mut state) = states[index] else {
                continue;
            };
            let instruction = code[index];
            if let Some(slot) = stored[index] {
                state.initialized |= 1_u64 << slot;
                state.private[slot] =
                    state.registers[usize::from(instruction.source())];
            } else if let Some(slot) = restored[index] {
                state.registers[usize::from(instruction.destination())] =
                    state.private[slot];
            } else {
                let advanced = advance(Advancing {
                    instruction,
                    state: &mut state,
                    peak: &mut frame_peak,
                });
                #[cfg(feature = "tracing")]
                if let Err(error) = &advanced {
                    ::tracing::debug!(
                        index,
                        ?instruction,
                        registers = ?state.registers,
                        ?error,
                        "private storage address proof failed"
                    );
                }
                advanced?;
                // LD_IMM64 owns both instruction words. Only a literal whose
                // complete value fits a displacement can refine an address;
                // pseudo map and symbol loads are not numeric constants.
                if instruction.opcode == 0x18
                    && instruction.source() == 0
                    && !addresses.get(index).copied().unwrap_or(false)
                {
                    let upper = code
                        .get(index + 1)
                        .filter(|upper| upper.opcode == 0)
                        .ok_or_else(|| {
                            error!(
                                InvalidInput,
                                "a wide constant has no second word"
                            )
                        })?;
                    let value = u64::from(instruction.immediate as u32)
                        | (u64::from(upper.immediate as u32) << 32);
                    state.registers[usize::from(instruction.destination())] =
                        Address::constant(value as i64);
                }
            }
            successors[index] = next_steps(Following { code, index })?;
            for destination in successors[index].into_iter().flatten() {
                changed |= arrive(Arrival {
                    states: &mut states[..code.len()],
                    destination,
                    state,
                })?;
            }
        }
        if !changed {
            break;
        }
    }
    for (index, slot) in restored.iter().enumerate().take(code.len()) {
        if let (Some(slot), Some(state)) = (slot, states[index]) {
            if state.initialized & (1_u64 << slot) == 0 {
                bail!(
                    InvalidInput,
                    "a private restore has no reaching spill on every incoming path"
                )
            }
        }
    }
    // A restore whose reaching stores all carry the same complete literal
    // needs no native stack read. Keep its instruction slot so branches and
    // relocations retain their original destinations.
    for index in 0..code.len() {
        if let (Some(slot), Some(state)) = (restored[index], states[index])
            && let Address::Constant(value) = state.private[slot]
        {
            code[index] = Insn::new(
                0xb7,
                code[index].destination(),
                0,
                0,
                i32::from(value),
            );
            restored[index] = None;
        }
    }
    for index in 0..code.len() {
        if let Some(slot) = stored[index]
            && !restored[..code.len()].contains(&Some(slot))
        {
            code[index] = Insn::new(0x05, 0, 0, 0, 0);
            stored[index] = None;
        }
    }
    let (colors, words) = pack::<STEPS>(Packing {
        stored: &stored[..code.len()],
        restored: &restored[..code.len()],
        successors: &successors[..code.len()],
        count,
    });
    let base = frame_peak
        .checked_add(7)
        .map(|bytes| bytes & !7)
        .ok_or_else(|| {
            error!(
                Unsupported,
                "the native frame extent overflowed before private storage"
            )
        })?;
    let peak = base.checked_add(u32::from(words) * 8).filter(|peak| *peak <= ceiling).ok_or_else(|| {
        error!(Unsupported, "guest frame ({base} bytes), call arguments and private slots ({words} words) exceed the native stack capacity ({ceiling} bytes)")
    })?;
    for index in 0..code.len() {
        if let Some(slot) = stored[index].or(restored[index]) {
            code[index].offset =
                -((base + (u32::from(colors[slot]) + 1) * 8) as i16);
        }
    }
    Ok(peak)
}

pub(crate) struct Calls<'a> {
    pub opened: &'a [Opened],
    pub relocations: &'a [Relocation],
}

struct Path<'a> {
    calls: &'a Calls<'a>,
    record: &'a Opened,
    ancestors: [Option<u32>; 8],
    depth: usize,
    bytes: u32,
}

fn check_path(mut path: Path<'_>) -> Result<()> {
    if path.depth == path.ancestors.len() {
        bail!(
            Unsupported,
            "Linux local calls exceed eight native invocations"
        )
    }
    if path.ancestors[..path.depth].contains(&Some(path.record.record)) {
        bail!(
            Unsupported,
            "Linux BPF forbids recursive native invocations"
        )
    }
    path.ancestors[path.depth] = Some(path.record.record);
    let bytes =
        path.bytes + path.record.frame_bytes.max(1).next_multiple_of(32);
    if bytes > 512 {
        bail!(
            Unsupported,
            "the combined native call stack exceeds 512 bytes"
        )
    }
    for relocation in path
        .calls
        .relocations
        .iter()
        .filter(|relocation| relocation.within == path.record.record)
    {
        let Some(record) = path
            .calls
            .opened
            .iter()
            .find(|record| record.record == relocation.record)
        else {
            // A later record remains a linker obligation. Admission runs
            // again as each subsequent record becomes available.
            continue;
        };
        check_path(Path {
            calls: path.calls,
            record,
            ancestors: path.ancestors,
            depth: path.depth + 1,
            bytes,
        })?;
    }
    Ok(())
}

pub(crate) fn calls(calls: Calls<'_>) -> Result<()> {
    for record in calls.opened {
        check_path(Path {
            calls: &calls,
            record,
            ancestors: [None; 8],
            depth: 0,
            bytes: 0,
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_width_literals_refine_frame_displacements() {
        for (low, high, admitted) in
            [(16, 0, true), (16, 1, false), (-16, -1, false)]
        {
            let mut code = [
                Insn::new(0xbf, 1, 10, 0, 0),
                Insn::new(0x07, 1, 0, 0, -32),
                Insn::new(0x18, 2, 0, 0, low),
                Insn::new(0, 0, 0, 0, high),
                Insn::new(0x0f, 1, 2, 0, 0),
                Insn::new(0x7a, 1, 0, 0, 42),
                Insn::new(0x95, 0, 0, 0, 0),
            ];
            let result = resolve::<7>(Resolving {
                code: &mut code,
                spills: &[None; 7],
                restores: &[None; 7],
                addresses: &[false; 7],
                frame_peak: 32,
                ceiling: 32,
                protect_borrowed: true,
            });
            assert_eq!(result.is_ok(), admitted, "literal {high}:{low}");
        }
    }

    #[test]
    fn differing_scalar_constants_cannot_prove_a_pointer_displacement() {
        let joined = Address::Constant(8).join(Address::Constant(16));
        assert_eq!(joined, Address::Other);
        let mut state = State::ENTRY;
        state.registers[1] = Address::Stack(-32);
        state.registers[2] = joined;
        advance(Advancing {
            instruction: Insn::new(0x0f, 1, 2, 0, 0),
            state: &mut state,
            peak: &mut 32,
        })
        .unwrap();
        assert_eq!(state.registers[1], Address::UnknownStack);
    }

    #[test]
    fn constant_products_keep_the_native_alu_width() {
        for (opcode, expected) in [
            (0x2f, Address::Constant(-6)),
            (0x2c, Address::Other),
            (0x27, Address::Constant(-6)),
            (0x24, Address::Other),
        ] {
            let mut state = State::ENTRY;
            state.registers[1] = Address::Constant(-2);
            state.registers[2] = Address::Constant(3);
            advance(Advancing {
                instruction: Insn::new(opcode, 1, 2, 0, 3),
                state: &mut state,
                peak: &mut 0,
            })
            .unwrap();
            assert_eq!(state.registers[1], expected);
        }
        let mut state = State::ENTRY;
        state.registers[1] = Address::Constant(0);
        state.registers[2] = Address::Stack(-16);
        advance(Advancing {
            instruction: Insn::new(0x2f, 1, 2, 0, 0),
            state: &mut state,
            peak: &mut 16,
        })
        .unwrap();
        assert_eq!(state.registers[1], Address::UnknownStack);
    }

    #[test]
    fn scalar_plus_pointer_retains_the_displacement_and_private_boundary() {
        for (offset, expected) in
            [(12, Address::Borrowed(12)), (-4, Address::Borrowed(-4))]
        {
            let mut state = State::ENTRY;
            state.registers[1] = Address::Constant(offset);
            state.registers[2] = Address::Borrowed(0);
            advance(Advancing {
                instruction: Insn::new(0x0f, 1, 2, 0, 0),
                state: &mut state,
                peak: &mut 0,
            })
            .unwrap();
            assert_eq!(state.registers[1], expected);
            let read = advance(Advancing {
                instruction: Insn::new(0x71, 0, 1, 0, 0),
                state: &mut state,
                peak: &mut 0,
            });
            assert_eq!(read.is_ok(), offset >= 0);
        }
    }
    #[test]
    fn mixed_scalar_paths_preserve_each_borrowed_boundary() {
        for scalar in
            [Address::Other, Address::Constant(0), Address::Constant(-1)]
        {
            for offset in [-8_i16, 0, 8] {
                let pointer = Address::Borrowed(offset);
                let joined = pointer.join(scalar);
                assert_eq!(joined, Address::MaybeBorrowed(offset));
                assert_eq!(scalar.join(pointer), joined);
                assert_eq!(joined.join(pointer), joined);
                assert_eq!(
                    joined.join(Address::Borrowed(offset + 1)),
                    Address::UnknownBorrowed
                );
                assert_eq!(
                    joined.join(Address::Stack(-8)),
                    Address::UnknownStack
                );
                for displacement in [-9_i16, 0, 9] {
                    let mut state = State::ENTRY;
                    state.registers[1] = joined;
                    let result = advance(Advancing {
                        instruction: Insn::new(0x71, 0, 1, displacement, 0),
                        state: &mut state,
                        peak: &mut 0,
                    });
                    assert_eq!(
                        result.is_ok(),
                        i32::from(offset) + i32::from(displacement) >= 0
                    );
                }
                let mut state = State::ENTRY;
                state.registers[1] = joined;
                state.registers[2] = Address::Other;
                advance(Advancing {
                    instruction: Insn::new(0x0f, 1, 2, 0, 0),
                    state: &mut state,
                    peak: &mut 0,
                })
                .unwrap();
                assert_eq!(state.registers[1], Address::UnknownBorrowed);
            }
        }
    }
}
