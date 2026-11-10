//! The uBPF Machine, whose target is a user space machine of eBPF words.
//!
//! The eBPF Machine writes each record, and the machine steps the program
//! that links the entry and every record its calls reach the way the kernel
//! runs eBPF: a call takes a frame of 512 bytes below the frame of its
//! caller, a run spans eight frames at most, and `r6` to `r10` hold across
//! each call. The machine holds the guest state the words reach through their
//! maps: linear memory is the value of map 0, and the globals are the value
//! of map 1, eight bytes each in ordinal order. An access outside the stack,
//! linear memory and the globals traps, and so does a call past the eighth
//! frame, so the machine demands zero attributes of the records it takes.
//! `Environment::enter` runs the entry with its one argument as the context
//! in `r1` and answers the values its return writes into the exchange area;
//! a run that leaves a value other than zero in the stop word stops with
//! `Interrupted`.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;

mod consts;

use ::alloc::{vec, vec::Vec};

use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Access, Architecture, Atomic, Binary, Compare, Convert, Label, Program,
        Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::polytime_machine_ebpf::EbpfMachine;
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
};

use self::consts::{FRAME, FRAMES, PLACE};

/// The Machine of uBPF; `UbpfMachine::try_from(&program)` lays the guest
/// state of `program` ahead of every record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UbpfMachine {
    /// The eBPF Machine, which writes the words of every record.
    ebpf: EbpfMachine,
    /// The entry of the program and the types of the values it returns.
    entry: Option<(u32, Vec<Type>)>,
    /// Linear memory, the value of map 0.
    memory: Vec<u8>,
    /// The globals, the value of map 1.
    globals: Vec<Value>,
}

/// Lays linear memory, its data and the globals of `program`.
impl TryFrom<&Program> for UbpfMachine {
    type Error = Error;

    fn try_from(program: &Program) -> Result<Self> {
        let mut machine = Self::default();
        machine.lay(program)?;
        Ok(machine)
    }
}

/// The guest state of the user space machine: linear memory, the globals and
/// the run of the entry.
impl Environment for UbpfMachine {
    fn memory(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn globals(&mut self) -> &mut [Value] {
        &mut self.globals
    }

    fn enter(
        &mut self,
        record: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        let entry = self.entry.as_ref().filter(|each| each.0 == record);
        let Some((_, types)) = entry else {
            bail!(Unsupported, "record {record} lies outside this environment")
        };
        let context = match *arguments {
            [] => 0,
            [context] => self::bits(context),
            _ => bail!(
                InvalidInput,
                "the entry takes one context, and {} arguments arrive",
                arguments.len()
            ),
        };
        let code = Vec::<u8>::try_from(&self.ebpf)?;
        let globals = self.globals.iter().map(|each| self::bits(*each));
        let mut globals: Vec<u8> = globals.flat_map(u64::to_le_bytes).collect();
        let area = self::run(&code, context, &mut self.memory, &mut globals);
        let (words, _) = globals.as_chunks::<8>();
        for (held, word) in self.globals.iter_mut().zip(words) {
            *held = self::value(held.ty(), u64::from_le_bytes(*word));
        }
        let area = area?;
        let Some((&0, values)) = area.split_first() else {
            bail!(Interrupted, "record {record} traps")
        };
        let answers = results.iter_mut().zip(values).zip(types);
        for ((answer, &word), &ty) in answers {
            *answer = self::value(ty, word);
        }
        Ok(())
    }
}

/// The uBPF target, which spells what the eBPF Machine spells and demands
/// zero attributes, the run keeping every access inside the guest state.
impl Machine for UbpfMachine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            spells: self.ebpf.capabilities().spells,
            architecture: Architecture::Ebpf,
            ..Capabilities::default()
        }
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        // an empty guest state takes the state of the program
        if self.memory.is_empty() && self.globals.is_empty() {
            self.lay(program)?;
        }
        self.ebpf.open(program, record)?;
        if program.entry == Some(record) {
            let results = &program.records[record.to_usize()].results;
            self.entry = Some((record, results.clone()));
        }
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        self.ebpf.close()
    }
}

impl UbpfMachine {
    /// Lays linear memory, its data and the globals of `program`.
    fn lay(&mut self, program: &Program) -> Result<()> {
        let pages = program.pages;
        let bytes = pages
            .checked_mul(PAGE)
            .and_then(|n| usize::try_from(n).ok());
        let mut memory = Vec::new();
        let reserved = |&n: &usize| memory.try_reserve_exact(n).is_ok();
        let Some(bytes) = bytes.filter(reserved) else {
            bail!(OutOfMemory, "{pages} pages pass the memory of the host")
        };
        memory.resize(bytes, 0);
        for data in &program.data {
            let start = usize::try_from(data.at).ok();
            let span = |at: usize| Some(at..at.checked_add(data.bytes.len())?);
            let place = start.and_then(span).and_then(|at| memory.get_mut(at));
            let Some(place) = place else {
                bail!(InvalidInput, "the data at {} lies past memory", data.at)
            };
            place.copy_from_slice(&data.bytes);
        }
        (self.memory, self.globals) = (memory, program.globals.clone());
        Ok(())
    }
}

/// The stack, linear memory and the globals of one run.
type Places<'a> = [&'a mut [u8]; 3];

emits! {
    emit_label(label: Label), emit_jump(to: Label),
    emit_branch(condition, to: Label),
    emit_switch(index, targets: &[Label], default: Label),
    emit_call(record: u32, arguments: &[Register], results: &[Register]),
    emit_call_indirect(callee, arguments: &[Register], results: &[Register]),
    emit_host(import: u32, arguments: &[Register], results: &[Register]),
    emit_return(values: &[Register]), emit_trap(),
    emit_const(to, value: Value), emit_move(to, from),
    emit_select(to, condition, then, otherwise),
    emit_unary(op: Unary, to, from), emit_binary(op: Binary, to, a, b),
    emit_compare(op: Compare, to, a, b), emit_convert(op: Convert, to, from),
    emit_load(to, access: Access, signed: bool),
    emit_store(from, access: Access),
    emit_atomic(op: Atomic, to, access: Access, value),
    emit_exchange(to, access: Access, expected, replacement), emit_fence(),
    emit_global_get(to, global: u32), emit_global_set(global: u32, from),
    emit_memory_size(to), emit_memory_grow(to, pages),
    emit_memory_copy(to, from, length), emit_memory_fill(to, value, length),
    emit_notify(to, access: Access, count),
    emit_wait(to, access: Access, expected, timeout),
    emit_memory_init(segment: u32, to, from, length),
    emit_data_drop(segment: u32), emit_table_get(to, table: u32, index),
    emit_table_set(table: u32, index, from), emit_table_size(to, table: u32),
    emit_table_grow(to, table: u32, value, count),
    emit_table_fill(table: u32, to, value, count),
    emit_table_copy(table: u32, source: u32, to, from, count),
    emit_table_init(table: u32, segment: u32, to, from, count),
    emit_elem_drop(segment: u32),
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the `size` bytes at `address` of a run: bit 40 and above name the
/// stack, linear memory or the globals, and an access outside them traps.
fn place<'a>(
    places: &'a mut Places<'_>,
    address: u64,
    size: usize,
) -> Result<&'a mut [u8]> {
    let index = (address >> PLACE).to_usize();
    let at = (address & ((1 << PLACE) - 1)).to_usize();
    let place = index.checked_sub(1).and_then(|k| places.get_mut(k));
    let bytes = place.and_then(|bytes| bytes.get_mut(at..)?.get_mut(..size));
    let Some(bytes) = bytes else {
        bail!(
            Interrupted,
            "{size} bytes at {address:#x} lie outside the guest"
        )
    };
    Ok(bytes)
}

/// Answers the `size` bytes at `address` of a run as a value.
fn read(places: &mut Places<'_>, address: u64, size: usize) -> Result<u64> {
    let mut bytes = [0; 8];
    bytes[..size].copy_from_slice(self::place(places, address, size)?);
    Ok(u64::from_le_bytes(bytes))
}

/// Steps `code` from its first word as the kernel runs eBPF, with `context`
/// in `r1`, map 0 holding `memory` and map 1 holding `globals`, and answers
/// the words of the exchange area of the entry as it leaves, the stop word
/// first. The register file spans every name a word spells, `r0` to `r10`
/// among them.
fn run(
    code: &[u8],
    context: u64,
    memory: &mut [u8],
    globals: &mut [u8],
) -> Result<Vec<u64>> {
    let (words, _) = code.as_chunks::<8>();
    let mut stack = vec![0; FRAMES * FRAME];
    let mut places = [stack.as_mut_slice(), memory, globals];
    // slot 0 of the frame of the entry, which holds the exchange area
    let slot = (1 << PLACE) + (FRAMES * FRAME - 8).to_u64();
    let (mut r, mut calls, mut pc) = ([0_u64; 16], Vec::new(), 0);
    (r[1], r[10]) = (context, slot + 8);
    loop {
        let here = pc;
        let Some(&[code, names, o0, o1, i0, i1, i2, i3]) = words.get(here)
        else {
            bail!(InvalidData, "word {here} lies past the program")
        };
        pc += 1;
        let (to, from) = (usize::from(names & 15), usize::from(names >> 4));
        let off = i16::from_le_bytes([o0, o1]);
        let imm = i32::from_le_bytes([i0, i1, i2, i3]);
        let k = i64::from(imm).cast_unsigned();
        let at = |base: u64| base.wrapping_add_signed(off.into());
        let size = [4, 2, 1, 8][usize::from((code >> 3) & 3)];
        let (class, mode, op) = (code & 7, code & 0xe0, code & 0xf0);
        // the 32-bit classes read and write the lower halves
        let narrow = class == 4 || class == 6;
        let b = if code & 8 == 0 { k } else { r[from] };
        let unsigned =
            |x: u64| if narrow { u64::from(x.low_half()) } else { x };
        let signed = |x: u64| {
            if narrow {
                i64::from(x.low_half().cast_signed())
            } else {
                x.cast_signed()
            }
        };
        let (ua, ub) = (unsigned(r[to]), unsigned(b));
        let (sa, sb) = (signed(r[to]), signed(b));
        match class {
            // a 64-bit value, or the address of the value of map 0 or 1 and
            // the offset in that value
            0 if code == 0x18 => {
                let Some(&[.., j0, j1, j2, j3]) = words.get(pc) else {
                    bail!(InvalidData, "word {pc} lies past the program")
                };
                pc += 1;
                let high = u32::from_le_bytes([j0, j1, j2, j3]);
                r[to] = match (from, imm) {
                    (0, _) => u64::from_halves(high, imm.cast_unsigned()),
                    (6, 0 | 1) => {
                        let place = u64::from(imm.cast_unsigned() + 2);
                        (place << PLACE) + u64::from(high)
                    }
                    _ => bail!(InvalidData, "word {here} names map {imm}"),
                };
            }
            1 if mode == 0x60 => {
                r[to] = self::read(&mut places, at(r[from]), size)?;
            }
            2 if mode == 0x60 => self::write(&mut places, at(r[to]), size, k)?,
            3 if mode == 0x60 => {
                self::write(&mut places, at(r[to]), size, r[from])?;
            }
            // the atomic operations, the fetch flag writing the value read
            3 if mode == 0xc0 && size >= 4 => {
                let address = at(r[to]);
                let old = self::read(&mut places, address, size)?;
                let fetch = imm & 1 == 1;
                let mask = u64::MAX >> (64 - 8 * size);
                let new = match imm & !1 {
                    0x00 => old.wrapping_add(r[from]),
                    0x40 => old | r[from],
                    0x50 => old & r[from],
                    0xa0 => old ^ r[from],
                    0xe0 if fetch => r[from],
                    0xf0 if fetch && old == r[0] & mask => r[from],
                    0xf0 if fetch => old,
                    _ => bail!(InvalidData, "{imm:#x} lies outside eBPF"),
                };
                self::write(&mut places, address, size, new)?;
                match imm {
                    0xf1 => r[0] = old,
                    _ if fetch => r[from] = old,
                    _ => {}
                }
            }
            // the operations: the offset 1 divides signed, and the offsets
            // 8, 16 and 32 move the sign of that many low bits
            4 | 7 => {
                let shift = ub & if narrow { 31 } else { 63 };
                r[to] = unsigned(match (op, off) {
                    (0x00, _) => ua.wrapping_add(ub),
                    (0x10, _) => ua.wrapping_sub(ub),
                    (0x20, _) => ua.wrapping_mul(ub),
                    (0x30, 0) => ua.checked_div(ub).unwrap_or(0),
                    (0x30, 1) if sb == 0 => 0,
                    (0x30, 1) => sa.wrapping_div(sb).cast_unsigned(),
                    (0x40, _) => ua | ub,
                    (0x50, _) => ua & ub,
                    (0x60, _) => ua << shift,
                    (0x70, _) => ua >> shift,
                    (0x80, _) => ua.wrapping_neg(),
                    (0x90, 0) => ua.checked_rem(ub).unwrap_or(ua),
                    (0x90, 1) if sb == 0 => ua,
                    (0x90, 1) => sa.wrapping_rem(sb).cast_unsigned(),
                    (0xa0, _) => ua ^ ub,
                    (0xb0, 0) => b,
                    (0xb0, 8 | 16 | 32) => {
                        let s = 64 - u32::from(off.cast_unsigned());
                        ((b << s).cast_signed() >> s).cast_unsigned()
                    }
                    (0xc0, _) => (sa >> shift).cast_unsigned(),
                    _ => bail!(InvalidData, "word {here} holds {code:#04x}"),
                });
            }
            // a call of a function of the program by the words between them
            5 if op == 0x80 && from == 1 => {
                if calls.len() + 1 == FRAMES {
                    bail!(Interrupted, "a call passes {FRAMES} frames")
                }
                calls.push((pc, [r[6], r[7], r[8], r[9], r[10]]));
                r[10] = r[10].wrapping_sub(FRAME.to_u64());
                pc = pc.wrapping_add_signed(imm.to_isize());
            }
            5 if op == 0x90 => match calls.pop() {
                Some((back, kept)) => {
                    pc = back;
                    r[6..11].copy_from_slice(&kept);
                }
                None => {
                    // the area runs from the address the slot holds up to
                    // the slot
                    let area = self::read(&mut places, slot, 8)?;
                    let length = slot.saturating_sub(area).to_usize();
                    let area = self::place(&mut places, area, length)?;
                    let words = area.as_chunks::<8>().0.iter().copied();
                    return Ok(words.map(u64::from_le_bytes).collect());
                }
            },
            5 | 6 => {
                let taken = match op {
                    0x00 if class == 5 => true,
                    0x10 => ua == ub,
                    0x20 => ua > ub,
                    0x30 => ua >= ub,
                    0x40 => ua & ub != 0,
                    0x50 => ua != ub,
                    0x60 => sa > sb,
                    0x70 => sa >= sb,
                    0xa0 => ua < ub,
                    0xb0 => ua <= ub,
                    0xc0 => sa < sb,
                    0xd0 => sa <= sb,
                    _ => bail!(InvalidData, "word {here} holds {code:#04x}"),
                };
                if taken {
                    pc = pc.wrapping_add_signed(off.into());
                }
            }
            _ => bail!(InvalidData, "word {here} holds {code:#04x}"),
        }
    }
}

/// Answers the value of `ty` the low bits of `bits` hold.
fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(bits.low_half()),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(bits.low_half()),
        Type::F64 => Value::F64(bits),
    }
}

/// Writes the `size` low bytes of `value` at `address` of a run.
fn write(
    places: &mut Places<'_>,
    address: u64,
    size: usize,
    value: u64,
) -> Result<()> {
    let bytes = value.to_le_bytes();
    self::place(places, address, size)?.copy_from_slice(&bytes[..size]);
    Ok(())
}

/// Writes the Emitter of the machine from one row per method, each operand of
/// the register type where the row spells its name alone: every method hands
/// its operands to the same method of the eBPF Machine.
macro emits($($method:ident($($name:ident $(: $ty:ty)?),*)),* $(,)?) {
    /// Writes every instruction through the eBPF Machine, whose words the run
    /// steps.
    impl Emitter for UbpfMachine {
        fn register(&mut self, ty: Type) -> Register {
            self.ebpf.register(ty)
        }

        fn label(&mut self) -> Label {
            self.ebpf.label()
        }

        $(fn $method(&mut self, $($name: operand!($($ty)?)),*) -> Result<()> {
            self.ebpf.$method($($name),*)
        })*
    }
}

/// Answers the type of an operand: the type its row names, or `Register`.
macro operand {
    () => { Register },
    ($ty:ty) => { $ty },
}
