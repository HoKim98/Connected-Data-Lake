//! Reaching a body by stepping it.
//!
//! This is what the interpreting half of the backend axis actually does. A
//! program is opened once into the step form `polytime-analysis` describes,
//! and then each step is read and performed in turn. Nothing is emitted, no
//! machine is reached, and no address is ever taken: a transfer names the
//! index of the step it lands on, which is what the step form carries, so
//! there is no program counter to compute and none is computed.
//!
//! # What is stepped and what is refused
//!
//! The whole integer core of PolyASM is stepped: constants, moves, the packed
//! and immediate arithmetic families, the extensions and truncations, the
//! displaced loads and stores, every branch the ISA fuses a comparison into,
//! calls, returns, frames and generic host calls. What is refused, and refused
//! by name, is a transfer through a register, `XJump` and `CallIndirect`.
//! Those name an address, and the step form deliberately has no addresses in
//! it: a pass deletes steps, so a program counter would be a number about a
//! body that no longer exists. The dedicated ePipe and runtime-work rows are
//! refused by name as well: this environment's host contract has no named
//! operation for any of them, and borrowing the generic ordinal call would
//! erase the roles the opcodes make distinct. Those are real limits of
//! stepping the shaped form and they are stated rather than papered over.
//!
//! Floating, vector and atomic steps are refused the same way and for a
//! plainer reason: this crate is about whether the boundary can express
//! stepping, and a fourth arithmetic bank does not make that question any
//! more answered.

extern crate alloc;

use alloc::collections::BTreeMap;

use ::polyasm_format::width::extension;
use ::polyasm_format::{
    executable::{Opcode, OperandLayout},
    register::Register,
    spill::Slot,
};
use ::polytime_backend_jit::analysis::steps::{Bodies, Step};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{
        BigPrimitive, Primitive, ShortPrimitive, SignedPrimitive, U64Primitive,
        UnsignedPrimitive,
    },
};

/// What one generic host call is answered by.
///
/// An interpreter reaches no [`::polytime_core::machine::Machine`], so the
/// host it asks is its own. This contract belongs only to
/// [`Opcode::CallIndirectHost`]. Dedicated ePipe and runtime-work opcodes do
/// not turn their named roles back into ordinals to pass through it.
pub trait Host {
    /// Answers the host operation one ordinal names.
    ///
    /// The answer is written into `answers` and its length returned.
    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize>;
}

/// The host that answers nothing.
///
/// A body full of host calls still steps against this, which is what a caller
/// testing the stepping and not the host wants.
#[derive(Copy, Clone, Debug, Default)]
pub struct SilentHost;

impl Host for SilentHost {
    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        Ok(0)
    }
}

/// How one run ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// The body it is entered at returned.
    Returned,
    /// A refusal is reached, at the step named.
    Trapped {
        /// The step the refusal stood at.
        step: u32,
    },
}

/// What one step did to the run it sits in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Went {
    /// The run continues at whatever step is now current.
    On,
    /// The body entered at has returned.
    Out,
    /// A refusal is reached.
    Stop,
}

/// One suspended body, held while another runs.
#[derive(Copy, Clone, Debug, Default)]
struct Suspended {
    at: u32,
    stack: u64,
    frames: usize,
}

/// Which way one comparison reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Compare {
    Equal,
    Unequal,
    SignedBelow,
    SignedNotAbove,
    SignedAbove,
    SignedNotBelow,
    Below,
    NotAbove,
    Above,
    NotBelow,
}

/// Where one branch's right operand comes from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Against {
    /// A second register.
    Register,
    /// One byte, sign extended.
    SignedByte,
    /// One byte, zero extended.
    Byte,
    /// Four bytes, sign extended.
    SignedWord,
    /// Four bytes, zero extended.
    Word,
}

#[derive(Copy, Clone, Debug)]
struct RegisterReading {
    register: Option<Register>,
}

#[derive(Copy, Clone, Debug)]
struct RegisterWriting {
    register: Option<Register>,
    value: u64,
}

pub struct InterpreterConfiguration<'a, 'o> {
    pub bodies: &'a Bodies,
    pub linear: &'a mut [u8],
    pub options: &'o crate::options::PulleyOptions,
}

/// The environment that reaches a body by stepping it.
///
/// Registers and call frames have fixed capacities. Private values are keyed
/// by invocation depth and semantic slot, separately from guest memory.
#[derive(Debug)]
pub struct Interpreter<'a, const REGISTERS: usize, const DEPTH: usize> {
    bodies: &'a Bodies,
    linear: &'a mut [u8],
    registers: [u64; REGISTERS],
    suspended: [Suspended; DEPTH],
    saved: [u64; DEPTH],
    slots: BTreeMap<(usize, Slot), u64>,
    depth: usize,
    frames: usize,
    stack: u64,
    /// The step this run is at, absent before it has entered a record.
    ///
    /// An `Option`, because a reserved index is
    /// one `+ 1` away from naming a real step, and the one arithmetic this
    /// field takes part in is exactly `at + 1`.
    at: Option<u32>,
    taken: u64,
}

impl<'a, const REGISTERS: usize, const DEPTH: usize>
    Interpreter<'a, REGISTERS, DEPTH>
{
    /// Reads an environment that will step `bodies` over `linear`.
    #[inline]
    pub fn new(configuration: InterpreterConfiguration<'a, '_>) -> Self {
        let InterpreterConfiguration {
            bodies,
            linear,
            options,
        } = configuration;
        let top = match options.stack_top {
            Some(top) => top,
            None => u64::from_usize(linear.len()),
        };
        Self {
            bodies,
            linear,
            registers: [0; REGISTERS],
            suspended: [Suspended::default(); DEPTH],
            saved: [0; DEPTH],
            slots: BTreeMap::new(),
            depth: 0,
            frames: 0,
            stack: top,
            at: None,
            taken: 0,
        }
    }

    /// Answers the guest register file.
    #[inline]
    pub fn registers(&mut self) -> &mut [u64; REGISTERS] {
        &mut self.registers
    }

    /// Answers the linear memory the guest addresses.
    #[inline]
    pub fn linear(&self) -> &[u8] {
        self.linear
    }

    /// Answers how many steps are performed.
    #[inline]
    pub const fn taken(&self) -> u64 {
        self.taken
    }

    /// Answers how deep the run currently stands.
    #[inline]
    pub const fn depth(&self) -> usize {
        self.depth
    }

    /// Answers the guest stack pointer.
    ///
    /// This is also the frame pointer a body reads through `XmovFp`. PolyASM
    /// opens a frame and then reserves its slack in two steps, and the address
    /// a body takes of its own locals is where that slack begins, which, on a
    /// stack that grows down, is exactly where the pointer stands once the
    /// reservation is made.
    #[inline]
    pub const fn stack(&self) -> u64 {
        self.stack
    }

    /// Answers how many frames stand open.
    #[inline]
    pub const fn frames(&self) -> usize {
        self.frames
    }

    /// Steps one record until it returns, refuses or runs out of steps.
    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        name = "pulley_enter",
        level = tracing::Level::INFO,
        skip(self, host),
        err(Display),
    ))]
    pub fn enter(
        &mut self,
        record: u32,
        host: &mut impl Host,
    ) -> Result<Status> {
        let Some(body) = self
            .bodies
            .bodies()
            .iter()
            .find(|body| body.record == record)
        else {
            bail!(NotFound, "the program carries no record {record}")
        };
        self.at = self.bodies.live_within(Some(body.first));
        if self.at.is_none() {
            bail!(InvalidData, "record {record} carries no step to enter")
        }
        self.depth = 0;
        self.slots.clear();
        self.taken = 0;
        loop {
            let Some(at) = self.at else {
                bail!(InvalidData, "a run is at no step at all")
            };
            let Some(step) = self.bodies.steps().get(at.to_usize()) else {
                bail!(InvalidData, "a transfer reached past the program")
            };
            let step = step.clone();
            self.taken += 1;
            match self.perform(&step, at, host)? {
                Went::On => {}
                Went::Out => return Ok(Status::Returned),
                Went::Stop => return Ok(Status::Trapped { step: at }),
            }
        }
    }

    #[inline]
    fn read(&self, reading: RegisterReading) -> Result<u64> {
        let RegisterReading { register } = reading;
        let Some(register) = register else {
            bail!(InvalidData, "a step reads an absent register")
        };
        let Some(value) = self.registers.get(usize::from(register.number()))
        else {
            bail!(
                InvalidData,
                "a step reads register {register:?}, which this file has not \
                 got"
            )
        };
        Ok(*value)
    }

    #[inline]
    fn write(&mut self, writing: RegisterWriting) -> Result<()> {
        let RegisterWriting { register, value } = writing;
        let Some(register) = register else {
            bail!(InvalidData, "a step writes an absent register")
        };
        let Some(slot) = self.registers.get_mut(usize::from(register.number()))
        else {
            bail!(
                InvalidData,
                "a step writes register {register:?}, which this file has not \
                 got"
            )
        };
        *slot = value;
        Ok(())
    }

    /// Answers the next live step after `at`, or refuses a body that runs off.
    fn onward(&mut self, at: u32) -> Result<Went> {
        let next = self.bodies.live_within(Some(at + 1));
        if next.is_none() {
            bail!(InvalidData, "a body ran past its last step")
        }
        self.at = next;
        Ok(Went::On)
    }

    fn land(&mut self, target: Option<u32>) -> Result<Went> {
        let landing = self.bodies.live_within(target);
        if landing.is_none() {
            bail!(InvalidData, "a transfer names a step nothing answers")
        }
        self.at = landing;
        Ok(Went::On)
    }

    fn address(&self, step: &Step) -> Result<usize> {
        let base = self.read(RegisterReading {
            register: step.regs[1],
        })?;
        let address = base.wrapping_add(unsigned(step.immediate));
        let Ok(address) = usize::try_from(address) else {
            bail!(InvalidData, "an access names an address no memory has")
        };
        Ok(address)
    }

    fn loaded(&self, step: &Step, width: usize) -> Result<&[u8]> {
        let at = self.address(step)?;
        let Some(cell) = self.linear.get(at..at + width) else {
            bail!(
                InvalidData,
                "an access of {width} bytes at {at} leaves the memory it is \
                 lent"
            )
        };
        Ok(cell)
    }

    fn store(&mut self, step: &Step, bytes: &[u8]) -> Result<()> {
        let at = self.address(step)?;
        let width = bytes.len();
        let Some(cell) = self.linear.get_mut(at..at + width) else {
            bail!(
                InvalidData,
                "a store of {width} bytes at {at} leaves the memory it is \
                 lent"
            )
        };
        cell.copy_from_slice(bytes);
        Ok(())
    }
}

/// Answers how one branch reads, where it is a branch at all.
const fn branch_form(opcode: Opcode) -> Option<(Compare, bool, Against)> {
    use Against::{Byte, Register, SignedByte, SignedWord, Word};
    use Compare::{
        Above, Below, Equal, NotAbove, NotBelow, SignedAbove, SignedBelow,
        SignedNotAbove, SignedNotBelow, Unequal,
    };
    Some(match opcode {
        Opcode::BrIfXeq32 => (Equal, false, Register),
        Opcode::BrIfXneq32 => (Unequal, false, Register),
        Opcode::BrIfXslt32 => (SignedBelow, false, Register),
        Opcode::BrIfXslteq32 => (SignedNotAbove, false, Register),
        Opcode::BrIfXult32 => (Below, false, Register),
        Opcode::BrIfXulteq32 => (NotAbove, false, Register),
        Opcode::BrIfXeq64 => (Equal, true, Register),
        Opcode::BrIfXneq64 => (Unequal, true, Register),
        Opcode::BrIfXslt64 => (SignedBelow, true, Register),
        Opcode::BrIfXslteq64 => (SignedNotAbove, true, Register),
        Opcode::BrIfXult64 => (Below, true, Register),
        Opcode::BrIfXulteq64 => (NotAbove, true, Register),
        Opcode::BrIfXeq32I8 => (Equal, false, SignedByte),
        Opcode::BrIfXeq32I32 => (Equal, false, SignedWord),
        Opcode::BrIfXneq32I8 => (Unequal, false, SignedByte),
        Opcode::BrIfXneq32I32 => (Unequal, false, SignedWord),
        Opcode::BrIfXslt32I8 => (SignedBelow, false, SignedByte),
        Opcode::BrIfXslt32I32 => (SignedBelow, false, SignedWord),
        Opcode::BrIfXsgt32I8 => (SignedAbove, false, SignedByte),
        Opcode::BrIfXsgt32I32 => (SignedAbove, false, SignedWord),
        Opcode::BrIfXslteq32I8 => (SignedNotAbove, false, SignedByte),
        Opcode::BrIfXslteq32I32 => (SignedNotAbove, false, SignedWord),
        Opcode::BrIfXsgteq32I8 => (SignedNotBelow, false, SignedByte),
        Opcode::BrIfXsgteq32I32 => (SignedNotBelow, false, SignedWord),
        Opcode::BrIfXult32U8 => (Below, false, Byte),
        Opcode::BrIfXult32U32 => (Below, false, Word),
        Opcode::BrIfXulteq32U8 => (NotAbove, false, Byte),
        Opcode::BrIfXulteq32U32 => (NotAbove, false, Word),
        Opcode::BrIfXugt32U8 => (Above, false, Byte),
        Opcode::BrIfXugt32U32 => (Above, false, Word),
        Opcode::BrIfXugteq32U8 => (NotBelow, false, Byte),
        Opcode::BrIfXugteq32U32 => (NotBelow, false, Word),
        Opcode::BrIfXeq64I8 => (Equal, true, SignedByte),
        Opcode::BrIfXeq64I32 => (Equal, true, SignedWord),
        Opcode::BrIfXneq64I8 => (Unequal, true, SignedByte),
        Opcode::BrIfXneq64I32 => (Unequal, true, SignedWord),
        Opcode::BrIfXslt64I8 => (SignedBelow, true, SignedByte),
        Opcode::BrIfXslt64I32 => (SignedBelow, true, SignedWord),
        Opcode::BrIfXsgt64I8 => (SignedAbove, true, SignedByte),
        Opcode::BrIfXsgt64I32 => (SignedAbove, true, SignedWord),
        Opcode::BrIfXslteq64I8 => (SignedNotAbove, true, SignedByte),
        Opcode::BrIfXslteq64I32 => (SignedNotAbove, true, SignedWord),
        Opcode::BrIfXsgteq64I8 => (SignedNotBelow, true, SignedByte),
        Opcode::BrIfXsgteq64I32 => (SignedNotBelow, true, SignedWord),
        Opcode::BrIfXult64U8 => (Below, true, Byte),
        Opcode::BrIfXult64U32 => (Below, true, Word),
        Opcode::BrIfXulteq64U8 => (NotAbove, true, Byte),
        Opcode::BrIfXulteq64U32 => (NotAbove, true, Word),
        Opcode::BrIfXugt64U8 => (Above, true, Byte),
        Opcode::BrIfXugt64U32 => (Above, true, Word),
        Opcode::BrIfXugteq64U8 => (NotBelow, true, Byte),
        Opcode::BrIfXugteq64U32 => (NotBelow, true, Word),
        _ => return None,
    })
}

/// Answers whether one comparison holds.
fn holds(kind: Compare, left: u64, right: u64, wide: bool) -> bool {
    if wide {
        match kind {
            Compare::Equal => left == right,
            Compare::Unequal => left != right,
            Compare::SignedBelow => signed(left) < signed(right),
            Compare::SignedNotAbove => signed(left) <= signed(right),
            Compare::SignedAbove => signed(left) > signed(right),
            Compare::SignedNotBelow => signed(left) >= signed(right),
            Compare::Below => left < right,
            Compare::NotAbove => left <= right,
            Compare::Above => left > right,
            Compare::NotBelow => left >= right,
        }
    } else {
        let left = low(left);
        let right = low(right);
        match kind {
            Compare::Equal => left == right,
            Compare::Unequal => left != right,
            Compare::SignedBelow => left.to_signed() < right.to_signed(),
            Compare::SignedNotAbove => left.to_signed() <= right.to_signed(),
            Compare::SignedAbove => left.to_signed() > right.to_signed(),
            Compare::SignedNotBelow => left.to_signed() >= right.to_signed(),
            Compare::Below => left < right,
            Compare::NotAbove => left <= right,
            Compare::Above => left > right,
            Compare::NotBelow => left >= right,
        }
    }
}

impl<const REGISTERS: usize, const DEPTH: usize>
    Interpreter<'_, REGISTERS, DEPTH>
{
    #[inline]
    fn load_bytes<const N: usize>(&self, step: &Step) -> Result<[u8; N]> {
        let mut bytes = [0_u8; N];
        bytes.copy_from_slice(self.loaded(step, N)?);
        Ok(bytes)
    }

    /// Answers the second operand of a packed arithmetic step.
    #[inline]
    fn operands(&self, step: &Step) -> Result<(u64, u64)> {
        Ok((
            self.read(RegisterReading {
                register: step.regs[1],
            })?,
            self.read(RegisterReading {
                register: step.regs[2],
            })?,
        ))
    }

    /// Performs one step and answers what it did to the run.
    ///
    /// Every arm is one instruction of PolyASM and nothing here reads ahead:
    /// the step form already carries the operands the decoder found, so a
    /// step is performed out of its own fields and never out of the bytes it
    /// came from.
    fn perform(
        &mut self,
        step: &Step,
        at: u32,
        host: &mut impl Host,
    ) -> Result<Went> {
        if let Some((kind, wide, against)) = branch_form(step.opcode) {
            let left = self.read(RegisterReading {
                register: step.regs[0],
            })?;
            let right = match against {
                Against::Register => self.read(RegisterReading {
                    register: step.regs[1],
                })?,
                Against::SignedByte => {
                    unsigned(lowest_byte_of_word(step.aux).to_signed().to_i64())
                }
                Against::Byte => u64::from(step.aux),
                Against::SignedWord => unsigned(step.aux.to_signed().to_i64()),
                Against::Word => u64::from(step.aux),
            };
            return if holds(kind, left, right, wide) {
                self.land(step.target)
            } else {
                self.onward(at)
            };
        }
        match step.opcode {
            Opcode::Nop => self.onward(at),
            Opcode::Trap => Ok(Went::Stop),
            Opcode::Ret => {
                drop(self.slots.split_off(&(self.depth, Slot { index: 0 })));
                if self.depth == 0 {
                    return Ok(Went::Out);
                }
                self.depth -= 1;
                let Some(resumed) = self.suspended.get(self.depth).copied()
                else {
                    bail!(InvalidData, "a return names no suspended call")
                };
                self.stack = resumed.stack;
                self.frames = resumed.frames;
                self.at = Some(resumed.at);
                Ok(Went::On)
            }
            Opcode::Jump => self.land(step.target),
            Opcode::XSpill64 => {
                let slot = Slot {
                    index: u16::try_from(step.aux).map_err(|_| {
                        error!(InvalidData, "a private slot exceeds u16")
                    })?,
                };
                let value = self.read(RegisterReading {
                    register: step.regs[0],
                })?;
                self.slots.insert((self.depth, slot), value);
                self.onward(at)
            }
            Opcode::XRestore64 => {
                let slot = Slot {
                    index: u16::try_from(step.aux).map_err(|_| {
                        error!(InvalidData, "a private slot exceeds u16")
                    })?,
                };
                let value =
                    self.slots.get(&(self.depth, slot)).copied().ok_or_else(
                        || {
                            error!(
                                InvalidData,
                                "a restore reads undefined private slot {}",
                                slot.index
                            )
                        },
                    )?;
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value,
                })?;
                self.onward(at)
            }
            Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | ::polyasm_format::operator_rows!() => {
                let Some(resume) = self.bodies.live_within(Some(at + 1)) else {
                    bail!(InvalidData, "a call sits at the end of its body")
                };
                let (stack, frames) = (self.stack, self.frames);
                let Some(slot) = self.suspended.get_mut(self.depth) else {
                    bail!(
                        OutOfMemory,
                        "a call reached deeper than this run may hold"
                    )
                };
                *slot = Suspended {
                    at: resume,
                    stack,
                    frames,
                };
                self.depth += 1;
                self.land(step.target)
            }
            Opcode::CallIndirectHost => {
                let arguments = [
                    self.read(RegisterReading {
                        register: Some(Register::R0),
                    })?,
                    self.read(RegisterReading {
                        register: Some(Register::R1),
                    })?,
                    self.read(RegisterReading {
                        register: Some(Register::R2),
                    })?,
                    self.read(RegisterReading {
                        register: Some(Register::R3),
                    })?,
                ];
                let mut answers = [0_u64; 2];
                let written = host.call(step.aux, &arguments, &mut answers)?;
                for (register, answer) in Register::EVERY
                    .iter()
                    .copied()
                    .zip(answers.iter().copied())
                    .take(written)
                {
                    self.write(RegisterWriting {
                        register: Some(register),
                        value: answer,
                    })?;
                }
                self.onward(at)
            }
            Opcode::EpipeRunHost => bail!(
                Unsupported,
                "EpipeRunHost has no named Pulley host contract"
            ),
            Opcode::RuntimeWorkRead => bail!(
                Unsupported,
                "RuntimeWorkRead has no named Pulley host contract"
            ),
            Opcode::RuntimeWorkAbort => bail!(
                Unsupported,
                "RuntimeWorkAbort has no named Pulley host contract"
            ),
            Opcode::RuntimeWorkWake => bail!(
                Unsupported,
                "RuntimeWorkWake has no named Pulley host contract"
            ),
            Opcode::RuntimeWorkWakeCurrent => bail!(
                Unsupported,
                "RuntimeWorkWakeCurrent has no named Pulley host contract"
            ),
            Opcode::BrIf => {
                if self.read(RegisterReading {
                    register: step.regs[0],
                })? != 0
                {
                    self.land(step.target)
                } else {
                    self.onward(at)
                }
            }
            Opcode::BrIfNot => {
                if self.read(RegisterReading {
                    register: step.regs[0],
                })? == 0
                {
                    self.land(step.target)
                } else {
                    self.onward(at)
                }
            }
            Opcode::BrTable32 => {
                let index = self.read(RegisterReading {
                    register: step.regs[0],
                })?;
                let arms = self.bodies.table(step);
                match index.try_to_usize().and_then(|index| arms.get(index)) {
                    Some(arm) => self.land(*arm),
                    None => self.onward(at),
                }
            }
            Opcode::PushFrame => {
                let stack = self.stack;
                let Some(slot) = self.saved.get_mut(self.frames) else {
                    bail!(
                        OutOfMemory,
                        "a frame opened deeper than this run may hold"
                    )
                };
                *slot = stack;
                self.frames += 1;
                self.onward(at)
            }
            Opcode::PopFrame => {
                if self.frames == 0 {
                    bail!(InvalidData, "a frame closed with none open")
                }
                self.frames -= 1;
                let Some(stack) = self.saved.get(self.frames).copied() else {
                    bail!(InvalidData, "a frame closed with none saved")
                };
                self.stack = stack;
                self.onward(at)
            }
            Opcode::StackAlloc32 => {
                let Some(stack) = self.stack.checked_sub(u64::from(step.aux))
                else {
                    bail!(InvalidData, "a reservation ran the stack past zero")
                };
                self.stack = stack;
                self.onward(at)
            }
            Opcode::StackFree32 => {
                self.stack = self.stack.wrapping_add(u64::from(step.aux));
                self.onward(at)
            }
            Opcode::XmovFp => {
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value: self.stack,
                })?;
                self.onward(at)
            }
            Opcode::Xzero => {
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value: 0,
                })?;
                self.onward(at)
            }
            Opcode::Xone => {
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value: 1,
                })?;
                self.onward(at)
            }
            Opcode::Xconst8
            | Opcode::Xconst16
            | Opcode::Xconst32
            | Opcode::Xconst64 => {
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value: unsigned(step.immediate),
                })?;
                self.onward(at)
            }
            Opcode::Xmov => {
                let value = self.read(RegisterReading {
                    register: step.regs[1],
                })?;
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value,
                })?;
                self.onward(at)
            }
            Opcode::XLoad8U32O32 => {
                let bytes = self.load_bytes::<1>(step)?;
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value: u64::from(first_of(bytes)),
                })?;
                self.onward(at)
            }
            Opcode::XLoad8S32O32 => {
                let bytes = self.load_bytes::<1>(step)?;
                let value =
                    i32::from(first_of(bytes).to_signed()).to_unsigned();
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value: u64::from(value),
                })?;
                self.onward(at)
            }
            Opcode::XLoad16LeU32O32 => {
                let bytes = self.load_bytes::<2>(step)?;
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value: u64::from(u16::from_le_bytes(bytes)),
                })?;
                self.onward(at)
            }
            Opcode::XLoad16LeS32O32 => {
                let bytes = self.load_bytes::<2>(step)?;
                let value = i32::from(u16::from_le_bytes(bytes).to_signed())
                    .to_unsigned();
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value: u64::from(value),
                })?;
                self.onward(at)
            }
            Opcode::XLoad32LeO32 => {
                let bytes = self.load_bytes::<4>(step)?;
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value: u64::from(u32::from_le_bytes(bytes)),
                })?;
                self.onward(at)
            }
            Opcode::XLoad64LeO32 => {
                let bytes = self.load_bytes::<8>(step)?;
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value: u64::from_le_bytes(bytes),
                })?;
                self.onward(at)
            }
            Opcode::XStore8O32 => {
                let value = lowest_byte(self.read(RegisterReading {
                    register: step.regs[0],
                })?);
                self.store(step, &[value])?;
                self.onward(at)
            }
            Opcode::XStore16LeO32 => {
                let value = lowest_half_word(self.read(RegisterReading {
                    register: step.regs[0],
                })?);
                self.store(step, &value.to_le_bytes())?;
                self.onward(at)
            }
            Opcode::XStore32LeO32 => {
                let value = low(self.read(RegisterReading {
                    register: step.regs[0],
                })?);
                self.store(step, &value.to_le_bytes())?;
                self.onward(at)
            }
            Opcode::XStore64LeO32 => {
                let value = self.read(RegisterReading {
                    register: step.regs[0],
                })?;
                self.store(step, &value.to_le_bytes())?;
                self.onward(at)
            }
            Opcode::MemoryCopy => {
                let destination = self.read(RegisterReading {
                    register: step.regs[0],
                })?;
                let source = self.read(RegisterReading {
                    register: step.regs[1],
                })?;
                let count = self.read(RegisterReading {
                    register: step.regs[2],
                })?;
                let Ok(destination) = usize::try_from(destination) else {
                    bail!(InvalidData, "a memory copy names no destination")
                };
                let Ok(source) = usize::try_from(source) else {
                    bail!(InvalidData, "a memory copy names no source")
                };
                let Ok(count) = usize::try_from(count) else {
                    bail!(InvalidData, "a memory copy names no byte count")
                };
                let Some(source_end) = source.checked_add(count) else {
                    bail!(InvalidData, "a memory copy source leaves memory")
                };
                let Some(destination_end) = destination.checked_add(count)
                else {
                    bail!(
                        InvalidData,
                        "a memory copy destination leaves memory"
                    )
                };
                if source_end > self.linear.len()
                    || destination_end > self.linear.len()
                {
                    bail!(InvalidData, "a memory copy leaves linear memory")
                }
                if source < destination_end && destination < source_end {
                    bail!(InvalidData, "a memory copy names overlapping runs")
                }
                unsafe {
                    ::core::ptr::copy_nonoverlapping(
                        self.linear.as_ptr().add(source),
                        self.linear.as_mut_ptr().add(destination),
                        count,
                    );
                }
                self.onward(at)
            }
            Opcode::MemoryMove => {
                let destination = self.read(RegisterReading {
                    register: step.regs[0],
                })?;
                let source = self.read(RegisterReading {
                    register: step.regs[1],
                })?;
                let count = self.read(RegisterReading {
                    register: step.regs[2],
                })?;
                let Ok(destination) = usize::try_from(destination) else {
                    bail!(InvalidData, "a memory move names no destination")
                };
                let Ok(source) = usize::try_from(source) else {
                    bail!(InvalidData, "a memory move names no source")
                };
                let Ok(count) = usize::try_from(count) else {
                    bail!(InvalidData, "a memory move names no byte count")
                };
                let Some(source_end) = source.checked_add(count) else {
                    bail!(InvalidData, "a memory move source leaves memory")
                };
                let Some(destination_end) = destination.checked_add(count)
                else {
                    bail!(
                        InvalidData,
                        "a memory move destination leaves memory"
                    )
                };
                if source_end > self.linear.len()
                    || destination_end > self.linear.len()
                {
                    bail!(InvalidData, "a memory move leaves linear memory")
                }
                self.linear.copy_within(source..source_end, destination);
                self.onward(at)
            }
            Opcode::MemorySet => {
                let destination = self.read(RegisterReading {
                    register: step.regs[0],
                })?;
                let fill = self.read(RegisterReading {
                    register: step.regs[1],
                })?;
                let count = self.read(RegisterReading {
                    register: step.regs[2],
                })?;
                let Ok(destination) = usize::try_from(destination) else {
                    bail!(InvalidData, "a memory set names no destination")
                };
                let Ok(count) = usize::try_from(count) else {
                    bail!(InvalidData, "a memory set names no byte count")
                };
                let Some(destination_end) = destination.checked_add(count)
                else {
                    bail!(InvalidData, "a memory set destination leaves memory")
                };
                let Some(destination) =
                    self.linear.get_mut(destination..destination_end)
                else {
                    bail!(InvalidData, "a memory set leaves linear memory")
                };
                let [fill, ..] = fill.to_le_bytes();
                destination.fill(fill);
                self.onward(at)
            }
            Opcode::MemoryCompare => {
                let lhs = self.read(RegisterReading {
                    register: step.regs[1],
                })?;
                let rhs = self.read(RegisterReading {
                    register: step.regs[2],
                })?;
                let count = self.read(RegisterReading {
                    register: step.regs[3],
                })?;
                let Ok(lhs) = usize::try_from(lhs) else {
                    bail!(InvalidData, "a memory comparison names no lhs")
                };
                let Ok(rhs) = usize::try_from(rhs) else {
                    bail!(InvalidData, "a memory comparison names no rhs")
                };
                let Ok(count) = usize::try_from(count) else {
                    bail!(
                        InvalidData,
                        "a memory comparison names no byte count"
                    )
                };
                let Some(lhs_end) = lhs.checked_add(count) else {
                    bail!(InvalidData, "a memory comparison lhs leaves memory")
                };
                let Some(rhs_end) = rhs.checked_add(count) else {
                    bail!(InvalidData, "a memory comparison rhs leaves memory")
                };
                let Some(lhs) = self.linear.get(lhs..lhs_end) else {
                    bail!(InvalidData, "a memory comparison lhs leaves memory")
                };
                let Some(rhs) = self.linear.get(rhs..rhs_end) else {
                    bail!(InvalidData, "a memory comparison rhs leaves memory")
                };
                let value = match lhs.cmp(rhs) {
                    ::core::cmp::Ordering::Less => (-1_i64).to_unsigned(),
                    ::core::cmp::Ordering::Equal => 0,
                    ::core::cmp::Ordering::Greater => 1,
                };
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value,
                })?;
                self.onward(at)
            }
            Opcode::MemoryCopy8 => {
                let destination = self.read(RegisterReading {
                    register: step.regs[0],
                })?;
                let source = self.read(RegisterReading {
                    register: step.regs[1],
                })?;
                let Ok(destination) = usize::try_from(destination) else {
                    bail!(
                        InvalidData,
                        "an eight-byte copy names no destination"
                    )
                };
                let Ok(source) = usize::try_from(source) else {
                    bail!(InvalidData, "an eight-byte copy names no source")
                };
                let Some(source_end) = source.checked_add(8) else {
                    bail!(
                        InvalidData,
                        "an eight-byte copy source leaves memory"
                    )
                };
                let Some(destination_end) = destination.checked_add(8) else {
                    bail!(
                        InvalidData,
                        "an eight-byte copy destination leaves memory"
                    )
                };
                if source_end > self.linear.len()
                    || destination_end > self.linear.len()
                {
                    bail!(
                        InvalidData,
                        "an eight-byte copy leaves linear memory"
                    )
                }
                let copied: [u8; 8] = self.linear[source..source_end]
                    .try_into()
                    .expect("an eight-byte copy has an eight-byte source");
                self.linear[destination..destination_end]
                    .copy_from_slice(&copied);
                self.onward(at)
            }
            Opcode::MemoryCopy64 => {
                let destination = self.read(RegisterReading {
                    register: step.regs[0],
                })?;
                let source = self.read(RegisterReading {
                    register: step.regs[1],
                })?;
                let Ok(destination) = usize::try_from(destination) else {
                    bail!(
                        InvalidData,
                        "a sixty-four-byte copy names no destination"
                    )
                };
                let Ok(source) = usize::try_from(source) else {
                    bail!(InvalidData, "a sixty-four-byte copy names no source")
                };
                let Some(source_end) = source.checked_add(64) else {
                    bail!(
                        InvalidData,
                        "a sixty-four-byte copy source leaves memory"
                    )
                };
                let Some(destination_end) = destination.checked_add(64) else {
                    bail!(
                        InvalidData,
                        "a sixty-four-byte copy destination leaves memory"
                    )
                };
                if source_end > self.linear.len()
                    || destination_end > self.linear.len()
                {
                    bail!(
                        InvalidData,
                        "a sixty-four-byte copy leaves linear memory"
                    )
                }
                let copied: [u8; 64] =
                    self.linear[source..source_end].try_into().expect(
                        "a sixty-four-byte copy has a sixty-four-byte source",
                    );
                self.linear[destination..destination_end]
                    .copy_from_slice(&copied);
                self.onward(at)
            }
            Opcode::CallIndirect => bail!(
                Unsupported,
                "{:?} transfers through an address, and the shaped step form \
                 carries no addresses",
                step.opcode
            ),
            _ => {
                let value = self.computed(step)?;
                self.write(RegisterWriting {
                    register: step.regs[0],
                    value,
                })?;
                self.onward(at)
            }
        }
    }

    /// Answers what one arithmetic or logical step writes.
    ///
    /// Every 32-bit family answers a 32-bit value widened by zeroes, which is
    /// what a machine holding a 32-bit result in a 64-bit register does.
    fn computed(&self, step: &Step) -> Result<u64> {
        if let Some(reads) = extension(step.opcode) {
            return Ok(reads.extended(self.read(RegisterReading {
                register: step.regs[1],
            })?));
        }
        Ok(match step.opcode {
            Opcode::Xadd32 => {
                let (left, right) = self.operands(step)?;
                wide(low(left).wrapping_add(low(right)))
            }
            Opcode::Xadd64 => {
                let (left, right) = self.operands(step)?;
                left.wrapping_add(right)
            }
            Opcode::Xsub32 => {
                let (left, right) = self.operands(step)?;
                wide(low(left).wrapping_sub(low(right)))
            }
            Opcode::Xsub64 => {
                let (left, right) = self.operands(step)?;
                left.wrapping_sub(right)
            }
            Opcode::XMul32 => {
                let (left, right) = self.operands(step)?;
                wide(low(left).wrapping_mul(low(right)))
            }
            Opcode::XMul64 => {
                let (left, right) = self.operands(step)?;
                left.wrapping_mul(right)
            }
            Opcode::XBand32 => {
                let (left, right) = self.operands(step)?;
                wide(low(left) & low(right))
            }
            Opcode::XBand64 => {
                let (left, right) = self.operands(step)?;
                left & right
            }
            Opcode::XBor32 => {
                let (left, right) = self.operands(step)?;
                wide(low(left) | low(right))
            }
            Opcode::XBor64 => {
                let (left, right) = self.operands(step)?;
                left | right
            }
            Opcode::XBxor32 => {
                let (left, right) = self.operands(step)?;
                wide(low(left) ^ low(right))
            }
            Opcode::XBxor64 => {
                let (left, right) = self.operands(step)?;
                left ^ right
            }
            Opcode::Xshl32 => {
                let (left, right) = self.operands(step)?;
                wide(low(left).wrapping_shl(low(right)))
            }
            Opcode::Xshl64 => {
                let (left, right) = self.operands(step)?;
                left.wrapping_shl(low(right))
            }
            Opcode::Xshr32U => {
                let (left, right) = self.operands(step)?;
                wide(low(left).wrapping_shr(low(right)))
            }
            Opcode::Xshr64U => {
                let (left, right) = self.operands(step)?;
                left.wrapping_shr(low(right))
            }
            Opcode::Xshr32S => {
                let (left, right) = self.operands(step)?;
                wide(signed_low(left).wrapping_shr(low(right)).to_unsigned())
            }
            Opcode::Xshr64S => {
                let (left, right) = self.operands(step)?;
                signed(left).wrapping_shr(low(right)).to_unsigned()
            }
            Opcode::Xrotl32 => {
                let (left, right) = self.operands(step)?;
                wide(low(left).rotate_left(low(right)))
            }
            Opcode::Xrotl64 => {
                let (left, right) = self.operands(step)?;
                left.rotate_left(low(right))
            }
            Opcode::Xrotr32 => {
                let (left, right) = self.operands(step)?;
                wide(low(left).rotate_right(low(right)))
            }
            Opcode::Xrotr64 => {
                let (left, right) = self.operands(step)?;
                left.rotate_right(low(right))
            }
            Opcode::XDiv32S
            | Opcode::XDiv32U
            | Opcode::XDiv64S
            | Opcode::XDiv64U
            | Opcode::XRem32S
            | Opcode::XRem32U
            | Opcode::XRem64S
            | Opcode::XRem64U => self.divided(step)?,
            Opcode::Xmin32U
            | Opcode::Xmin32S
            | Opcode::Xmax32U
            | Opcode::Xmax32S
            | Opcode::Xmin64U
            | Opcode::Xmin64S
            | Opcode::Xmax64U
            | Opcode::Xmax64S => self.bounded(step)?,
            Opcode::Xeq32
            | Opcode::Xneq32
            | Opcode::Xslt32
            | Opcode::Xslteq32
            | Opcode::Xult32
            | Opcode::Xulteq32
            | Opcode::Xeq64
            | Opcode::Xneq64
            | Opcode::Xslt64
            | Opcode::Xslteq64
            | Opcode::Xult64
            | Opcode::Xulteq64 => self.tested(step)?,
            Opcode::Xshl32U6 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .wrapping_shl(step.aux),
            ),
            Opcode::Xshr32UU6 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .wrapping_shr(step.aux),
            ),
            Opcode::Xshr32SU6 => wide(
                signed_low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .wrapping_shr(step.aux)
                .to_unsigned(),
            ),
            Opcode::Xshl64U6 => self
                .read(RegisterReading {
                    register: step.regs[1],
                })?
                .wrapping_shl(step.aux),
            Opcode::Xshr64UU6 => self
                .read(RegisterReading {
                    register: step.regs[1],
                })?
                .wrapping_shr(step.aux),
            Opcode::Xshr64SU6 => signed(self.read(RegisterReading {
                register: step.regs[1],
            })?)
            .wrapping_shr(step.aux)
            .to_unsigned(),
            Opcode::Xadd32U8 | Opcode::Xadd32U32 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .wrapping_add(low(self.folded(step))),
            ),
            Opcode::Xadd64U8 | Opcode::Xadd64U32 => self
                .read(RegisterReading {
                    register: step.regs[1],
                })?
                .wrapping_add(self.folded(step)),
            Opcode::Xsub32U8 | Opcode::Xsub32U32 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .wrapping_sub(low(self.folded(step))),
            ),
            Opcode::Xsub64U8 | Opcode::Xsub64U32 => self
                .read(RegisterReading {
                    register: step.regs[1],
                })?
                .wrapping_sub(self.folded(step)),
            Opcode::Xmul32S8 | Opcode::Xmul32S32 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .wrapping_mul(low(self.folded(step))),
            ),
            Opcode::Xmul64S8 | Opcode::Xmul64S32 => self
                .read(RegisterReading {
                    register: step.regs[1],
                })?
                .wrapping_mul(self.folded(step)),
            Opcode::Xband32S8 | Opcode::Xband32S32 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?) & low(self.folded(step)),
            ),
            Opcode::Xband64S8 | Opcode::Xband64S32 => {
                self.read(RegisterReading {
                    register: step.regs[1],
                })? & self.folded(step)
            }
            Opcode::Xbor32S8 | Opcode::Xbor32S32 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?) | low(self.folded(step)),
            ),
            Opcode::Xbor64S8 | Opcode::Xbor64S32 => {
                self.read(RegisterReading {
                    register: step.regs[1],
                })? | self.folded(step)
            }
            Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?) ^ low(self.folded(step)),
            ),
            Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => {
                self.read(RegisterReading {
                    register: step.regs[1],
                })? ^ self.folded(step)
            }
            Opcode::Xneg32 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .wrapping_neg(),
            ),
            Opcode::Xneg64 => self
                .read(RegisterReading {
                    register: step.regs[1],
                })?
                .wrapping_neg(),
            Opcode::XBnot32 => wide(!low(self.read(RegisterReading {
                register: step.regs[1],
            })?)),
            Opcode::XBnot64 => !self.read(RegisterReading {
                register: step.regs[1],
            })?,
            Opcode::XAbs32 => wide(
                signed_low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .unsigned_abs(),
            ),
            Opcode::XAbs64 => signed(self.read(RegisterReading {
                register: step.regs[1],
            })?)
            .unsigned_abs(),
            Opcode::Xclz32 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .leading_zeros(),
            ),
            Opcode::Xclz64 => u64::from(
                self.read(RegisterReading {
                    register: step.regs[1],
                })?
                .leading_zeros(),
            ),
            Opcode::Xctz32 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .trailing_zeros(),
            ),
            Opcode::Xctz64 => u64::from(
                self.read(RegisterReading {
                    register: step.regs[1],
                })?
                .trailing_zeros(),
            ),
            Opcode::Xpopcnt32 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .count_ones(),
            ),
            Opcode::Xpopcnt64 => u64::from(
                self.read(RegisterReading {
                    register: step.regs[1],
                })?
                .count_ones(),
            ),
            Opcode::Bswap16 => u64::from(
                lowest_half_word(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .swap_bytes(),
            ),
            Opcode::Bswap32 => wide(
                low(self.read(RegisterReading {
                    register: step.regs[1],
                })?)
                .swap_bytes(),
            ),
            Opcode::Bswap64 => self
                .read(RegisterReading {
                    register: step.regs[1],
                })?
                .swap_bytes(),
            _ => bail!(
                Unsupported,
                "{:?} is not a step this environment performs",
                step.opcode
            ),
        })
    }

    /// Answers the immediate one folded arithmetic step carries.
    ///
    /// The narrow families put it where the decoder puts an immediate and the
    /// four-byte family where it puts an unsigned auxiliary, so this reads
    /// the field the opcode's own schema filled rather than guessing which of
    /// the two is set.
    #[inline]
    fn folded(&self, step: &Step) -> u64 {
        match step.opcode.operand_layout() {
            OperandLayout::TwoRegistersU32 => u64::from(step.aux),
            _ => unsigned(step.immediate),
        }
    }

    fn divided(&self, step: &Step) -> Result<u64> {
        let (left, right) = self.operands(step)?;
        let whole = matches!(
            step.opcode,
            Opcode::XDiv64S
                | Opcode::XDiv64U
                | Opcode::XRem64S
                | Opcode::XRem64U
        );
        let divisor = if whole { right } else { u64::from(low(right)) };
        if divisor == 0 {
            bail!(InvalidData, "a division names a divisor of zero")
        }
        Ok(match step.opcode {
            Opcode::XDiv32S => wide(
                signed_low(left)
                    .wrapping_div(signed_low(right))
                    .to_unsigned(),
            ),
            Opcode::XDiv32U => wide(low(left) / low(right)),
            Opcode::XDiv64S => {
                signed(left).wrapping_div(signed(right)).to_unsigned()
            }
            Opcode::XDiv64U => left / right,
            Opcode::XRem32S => wide(
                signed_low(left)
                    .wrapping_rem(signed_low(right))
                    .to_unsigned(),
            ),
            Opcode::XRem32U => wide(low(left) % low(right)),
            Opcode::XRem64S => {
                signed(left).wrapping_rem(signed(right)).to_unsigned()
            }
            _ => left % right,
        })
    }

    fn bounded(&self, step: &Step) -> Result<u64> {
        let (left, right) = self.operands(step)?;
        Ok(match step.opcode {
            Opcode::Xmin32U => wide(Ord::min(low(left), low(right))),
            Opcode::Xmax32U => wide(Ord::max(low(left), low(right))),
            Opcode::Xmin32S => wide(
                Ord::min(signed_low(left), signed_low(right)).to_unsigned(),
            ),
            Opcode::Xmax32S => wide(
                Ord::max(signed_low(left), signed_low(right)).to_unsigned(),
            ),
            Opcode::Xmin64U => Ord::min(left, right),
            Opcode::Xmax64U => Ord::max(left, right),
            Opcode::Xmin64S => {
                Ord::min(signed(left), signed(right)).to_unsigned()
            }
            _ => Ord::max(signed(left), signed(right)).to_unsigned(),
        })
    }

    fn tested(&self, step: &Step) -> Result<u64> {
        let (left, right) = self.operands(step)?;
        let (kind, wide) = match step.opcode {
            Opcode::Xeq32 => (Compare::Equal, false),
            Opcode::Xneq32 => (Compare::Unequal, false),
            Opcode::Xslt32 => (Compare::SignedBelow, false),
            Opcode::Xslteq32 => (Compare::SignedNotAbove, false),
            Opcode::Xult32 => (Compare::Below, false),
            Opcode::Xulteq32 => (Compare::NotAbove, false),
            Opcode::Xeq64 => (Compare::Equal, true),
            Opcode::Xneq64 => (Compare::Unequal, true),
            Opcode::Xslt64 => (Compare::SignedBelow, true),
            Opcode::Xslteq64 => (Compare::SignedNotAbove, true),
            Opcode::Xult64 => (Compare::Below, true),
            _ => (Compare::NotAbove, true),
        };
        Ok(held_by(holds(kind, left, right, wide)))
    }
}

/// The first byte of a fixed-width buffer a load filled.
///
/// A one-byte load answers a buffer of exactly one byte, so the read is total
/// and is written as a pattern, where an index could be out of range if the
/// width ever changed.
#[inline]
const fn first_of(bytes: [u8; 1]) -> u8 {
    let [first] = bytes;
    first
}

/// Answers whether one comparison's result in the width a register holds.
///
/// PolyASM's comparison steps write one or zero into a 64-bit register, so
/// the two values are the whole of the answer.
#[inline]
fn held_by(holds: bool) -> u64 {
    if holds { u64::ONE } else { u64::ZERO }
}

/// The low half of a register, which is the operand a 32-bit step reads.
///
/// A 32-bit step leaves the high half of its operand out of the operation
/// entirely, so dropping it is the operation itself, and this is where that
/// is said once for every step that does it.
#[inline]
const fn low(value: u64) -> u32 {
    let [first, second, third, fourth, ..] = value.to_le_bytes();
    u32::from_le_bytes([first, second, third, fourth])
}

/// The lowest byte of a register.
#[inline]
const fn lowest_byte(value: u64) -> u8 {
    let [first, ..] = value.to_le_bytes();
    first
}

/// The lowest byte of a 32-bit operand field.
///
/// A signed byte immediate is carried in a 32-bit auxiliary field and means
/// only its lowest byte, so the other three are dropped here where that is
/// visible.
#[inline]
const fn lowest_byte_of_word(value: u32) -> u8 {
    let [first, ..] = value.to_le_bytes();
    first
}

/// The lowest two bytes of a register.
#[inline]
const fn lowest_half_word(value: u64) -> u16 {
    let [first, second, ..] = value.to_le_bytes();
    u16::from_le_bytes([first, second])
}

/// A register read as signed.
#[inline]
fn signed(value: u64) -> i64 {
    value.to_signed()
}

/// The low half of a register read as signed.
#[inline]
fn signed_low(value: u64) -> i32 {
    low(value).to_signed()
}

/// A signed answer placed back into a register.
#[inline]
fn unsigned(value: i64) -> u64 {
    value.to_unsigned()
}

/// A 32-bit answer placed back into a register, its high half cleared.
///
/// PolyASM's 32-bit steps define the high half of their result as zero, so
/// the widening is part of the step's meaning and not a convenience.
#[inline]
fn wide(value: u32) -> u64 {
    u64::from(value)
}
