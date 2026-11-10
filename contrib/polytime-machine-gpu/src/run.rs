//! A run of the module over the lanes of one block: each thread steps the
//! lines of its functions, and a barrier holds each thread until every
//! running thread of the block arrives.

use ::alloc::{collections::BTreeMap, vec, vec::Vec};

use ::polytime_core::Result;
use ::wasm_direct_core::{error::bail, primitive::ShortPrimitive};

use crate::{
    consts::{LANES, REGION, SHARED},
    ptx::{self, Arg, At, Function, Line, Module, Name, Reg, Space},
};

/// One run of the module over its regions: linear memory, the globals and
/// the exchange area.
pub(crate) struct Run<'a> {
    /// The module the run steps.
    module: &'a Module<'a>,
    /// The line of each landing, by function and label.
    landings: BTreeMap<(Name, u32), usize>,
    /// Linear memory, the globals and the exchange area.
    regions: [&'a mut [u8]; 3],
    /// The shared array of the block.
    shared: Vec<u8>,
}

/// One call of a function: the function, its next line, its registers and
/// the registers of the caller its answers fill.
struct Frame<'a> {
    name: Name,
    function: &'a Function,
    at: usize,
    regs: BTreeMap<Reg, u64>,
    results: &'a [Reg],
}

impl<'a> Run<'a> {
    /// Answers the run of `module` over `regions`.
    pub(crate) fn new(
        module: &'a Module<'a>,
        regions: [&'a mut [u8]; 3],
    ) -> Self {
        let mut landings = BTreeMap::new();
        for (&name, function) in &module.functions {
            for (at, line) in function.lines.iter().enumerate() {
                if let Line::Label(label) = *line {
                    landings.insert((name, label), at);
                }
            }
        }
        let shared = vec![0; 8 * SHARED.to_usize()];
        Self {
            module,
            landings,
            regions,
            shared,
        }
    }

    /// Runs the entry on every lane of the block with the bits of `values`
    /// in its parameters, until every thread ends.
    pub(crate) fn run(&mut self, values: [u64; 4]) -> Result<()> {
        let module = self.module;
        let mut threads = Vec::new();
        for _ in 0..LANES {
            let entry = Frame::new(module, Name::Entry, values, &[])?;
            threads.push((vec![entry], false));
        }
        loop {
            for (lane, (frames, waits)) in (0..).zip(&mut threads) {
                while !*waits && !frames.is_empty() {
                    self.step(frames, waits, lane)?;
                }
            }
            if threads.iter().all(|(frames, _)| frames.is_empty()) {
                return Ok(());
            }
            // every running thread rests at a barrier
            threads.iter_mut().for_each(|(_, waits)| *waits = false);
        }
    }

    /// Steps the next line of the innermost call of the thread on `lane`,
    /// `waits` holding the thread at a barrier.
    fn step(
        &mut self,
        frames: &mut Vec<Frame<'a>>,
        waits: &mut bool,
        lane: u32,
    ) -> Result<()> {
        let module = self.module;
        let Some(frame) = frames.last_mut() else {
            return Ok(());
        };
        let function = frame.function;
        let Some(line) = function.lines.get(frame.at) else {
            bail!(InvalidData, "{} runs past its end", frame.name)
        };
        frame.at += 1;
        match *line {
            Line::Label(_) | Line::Fence => {}
            Line::Alu {
                op,
                ty,
                to,
                ref args,
            } => {
                let mut values = [0; 3];
                for (value, &arg) in values.iter_mut().zip(args) {
                    *value = frame.arg(arg, lane);
                }
                frame.set(to, op.apply(ty, values));
            }
            Line::Load { space, ty, to, at } => {
                let place = self.place(space, frame.address(at), ty.bits())?;
                let bits = self::word(place);
                let bits = if ty.signed() {
                    ptx::extend(bits, ty.bits()).cast_unsigned()
                } else {
                    bits
                };
                frame.set(to, bits);
            }
            Line::Store {
                space,
                ty,
                at,
                from,
            } => {
                let place = self.place(space, frame.address(at), ty.bits())?;
                self::put(place, frame.get(from));
            }
            Line::Bra { when, to } => {
                let holds = |(flag, holds): (Reg, bool)| {
                    (frame.get(flag) != 0) == holds
                };
                if when.is_none_or(holds) {
                    frame.at = self.landing(frame.name, to)?;
                }
            }
            Line::Brx { index, ref targets } => {
                let index = frame.get(index);
                let target = usize::try_from(index).ok();
                let Some(&to) = target.and_then(|k| targets.get(k)) else {
                    bail!(InvalidData, "index {index} passes the targets")
                };
                frame.at = self.landing(frame.name, to)?;
            }
            Line::Call {
                to,
                ref args,
                ref results,
            } => {
                let values: Vec<u64> =
                    args.iter().map(|&arg| frame.arg(arg, lane)).collect();
                frames.push(Frame::new(module, to, values, results)?);
            }
            Line::Ret(ref values) => {
                let values: Vec<u64> =
                    values.iter().map(|&reg| frame.get(reg)).collect();
                let results = frame.results;
                frames.pop();
                if let Some(caller) = frames.last_mut() {
                    for (&reg, bits) in results.iter().zip(values) {
                        caller.set(reg, bits);
                    }
                }
            }
            Line::Barrier => *waits = true,
            Line::Exit => frames.clear(),
        }
        Ok(())
    }

    /// Answers the line of the landing of `label` in the function `name`.
    fn landing(&self, name: Name, label: u32) -> Result<usize> {
        match self.landings.get(&(name, label)) {
            Some(&at) => Ok(at),
            None => bail!(InvalidData, "label {label} lies outside {name}"),
        }
    }

    /// Answers the bytes of a value of `bits` bits at `address` of `space`,
    /// or the stop of an access outside the regions or off its alignment.
    fn place(
        &mut self,
        space: Space,
        address: u64,
        bits: u32,
    ) -> Result<&mut [u8]> {
        let count = u64::from(bits / 8);
        let (region, offset) = match space {
            Space::Shared => (Some(&mut *self.shared), address),
            _ => {
                let region = usize::try_from(address >> REGION).ok();
                let region = region.and_then(|k| k.checked_sub(1));
                let region = region.and_then(|k| self.regions.get_mut(k));
                (region.map(|each| &mut **each), address % (1 << REGION))
            }
        };
        let start = usize::try_from(offset).ok();
        let range = start.and_then(|start| {
            Some(start..start.checked_add(count.to_usize())?)
        });
        let place = region
            .zip(range)
            .and_then(|(region, range)| region.get_mut(range));
        match place {
            Some(place) if address.is_multiple_of(count) => Ok(place),
            _ => bail!(
                Interrupted,
                "{count} bytes at {address:#x} lie outside the regions or off \
                 their alignment"
            ),
        }
    }
}

impl<'a> Frame<'a> {
    /// Answers the call of the function `name` of `module` with the bits of
    /// `values` in its parameters, its answers filling `results`.
    fn new(
        module: &'a Module<'a>,
        name: Name,
        values: impl IntoIterator<Item = u64>,
        results: &'a [Reg],
    ) -> Result<Self> {
        let Some(function) = module.functions.get(&name) else {
            bail!(InvalidData, "{name} lies outside the module")
        };
        let mut frame = Self {
            name,
            function,
            at: 0,
            regs: BTreeMap::new(),
            results,
        };
        for (&reg, bits) in function.parameters.iter().zip(values) {
            frame.set(reg, bits);
        }
        Ok(frame)
    }

    /// Answers the bits `reg` holds.
    fn get(&self, reg: Reg) -> u64 {
        self.regs.get(&reg).copied().unwrap_or(0)
    }

    /// Writes the bits of `bits` the kind of `reg` spans into `reg`.
    fn set(&mut self, reg: Reg, bits: u64) {
        let bits = bits & (u64::MAX >> (64 - reg.kind.bits()));
        self.regs.insert(reg, bits);
    }

    /// Answers the bits of `arg` on the thread of `lane`.
    fn arg(&self, arg: Arg, lane: u32) -> u64 {
        match arg {
            Arg::Reg(reg) => self.get(reg),
            Arg::Imm(bits) => bits,
            Arg::Tid => lane.into(),
            Arg::Ntid => LANES.into(),
        }
    }

    /// Answers the address `at` names.
    fn address(&self, at: At) -> u64 {
        match at {
            At::Reg(reg, offset) => self.get(reg).wrapping_add(offset),
            At::Shared(offset) => offset,
        }
    }
}

/// Answers the little-endian word `bytes` hold.
pub(crate) fn word(bytes: &[u8]) -> u64 {
    let mut word = [0; 8];
    word[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(word)
}

/// Writes the low bytes of `bits` over `bytes`, little-endian.
fn put(bytes: &mut [u8], bits: u64) {
    let count = bytes.len();
    bytes.copy_from_slice(&bits.to_le_bytes()[..count]);
}
