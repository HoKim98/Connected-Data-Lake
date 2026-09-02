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
//! The whole integer core of PolyASM is stepped: constants, moves, the
//! packed and immediate arithmetic families, the extensions and truncations,
//! the displaced loads and stores, every branch the ISA fuses a comparison
//! into, calls, returns, frames and host calls. What is refused, and refused
//! by name, is a transfer through a register -- `XJump` and `CallIndirect`.
//! Those name an address, and the step form deliberately has no addresses in
//! it: a pass deletes steps, so a program counter would be a number about a
//! body that no longer exists. That is a real limit of stepping the shaped
//! form and it is stated rather than papered over.
//!
//! Floating, vector and atomic steps are refused the same way and for a
//! plainer reason: this crate is about whether the boundary can express
//! stepping, and a fourth arithmetic bank does not make that question any
//! more answered.

extern crate alloc;

use ::polyasm_format::executable::{Opcode, OperandLayout};
use ::polytime_analysis::steps::{Bodies, Step};
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

/// What one host call is answered by.
///
/// An interpreter reaches no [`::polytime_core::machine::Machine`], so the
/// host it asks is its own. The shape is the machine trait's `call` and not
/// an accident: a host call means the same thing whichever way a body was
/// reached.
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
    /// The body it was entered at returned.
    Returned,
    /// A refusal was reached, at the step named.
    Trapped {
        /// The step the refusal stood at.
        step: u32,
    },
    /// The run reached the step limit it was given.
    Exhausted,
}

/// What one step did to the run it sits in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Went {
    /// The run continues at whatever step is now current.
    On,
    /// The body entered at has returned.
    Out,
    /// A refusal was reached.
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

/// The environment that reaches a body by stepping it.
///
/// Every buffer is either a const-generic array or a slice the caller lent,
/// so a run holds exactly what it was given and nothing grows underneath it.
#[derive(Debug)]
pub struct Interpreter<'a, const REGISTERS: usize, const DEPTH: usize> {
    bodies: &'a Bodies,
    linear: &'a mut [u8],
    registers: [u64; REGISTERS],
    suspended: [Suspended; DEPTH],
    saved: [u64; DEPTH],
    depth: usize,
    frames: usize,
    stack: u64,
    /// The step this run is at, absent before it has entered a record.
    ///
    /// An `Option` rather than a reserved index because a reserved index is
    /// one `+ 1` away from naming a real step, and the one arithmetic this
    /// field takes part in is exactly `at + 1`.
    at: Option<u32>,
    taken: u64,
    limit: u64,
}

impl<'a, const REGISTERS: usize, const DEPTH: usize>
    Interpreter<'a, REGISTERS, DEPTH>
{
    /// Reads an environment that will step `bodies` over `linear`.
    pub fn new(
        bodies: &'a Bodies,
        linear: &'a mut [u8],
        options: &crate::options::PulleyOptions,
    ) -> Self {
        let top = if options.stack_top == 0 {
            linear.len() as u64
        } else {
            options.stack_top
        };
        Self {
            bodies,
            linear,
            registers: [0; REGISTERS],
            suspended: [Suspended::default(); DEPTH],
            saved: [0; DEPTH],
            depth: 0,
            frames: 0,
            stack: top,
            at: None,
            taken: 0,
            limit: options.step_limit,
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

    /// Answers how many steps have been performed.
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
    /// opens a frame and then reserves its slack in two steps, and the
    /// address a body takes of its own locals is where that slack begins --
    /// which, on a stack that grows down, is exactly where the pointer stands
    /// once the reservation has been made.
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
        self.at = self.bodies.live_at(Some(body.first));
        if self.at.is_none() {
            bail!(InvalidData, "record {record} carries no step to enter")
        }
        self.depth = 0;
        self.taken = 0;
        loop {
            if self.limit != 0 && self.taken == self.limit {
                return Ok(Status::Exhausted);
            }
            let Some(at) = self.at else {
                bail!(InvalidData, "a run is at no step at all")
            };
            let Some(step) = self.bodies.steps().get(at as usize) else {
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

    fn read(&self, register: u8) -> Result<u64> {
        let Some(value) = self.registers.get(register as usize) else {
            bail!(
                InvalidData,
                "a step reads register {register}, which this file has not \
                 got"
            )
        };
        Ok(*value)
    }

    fn write(&mut self, register: u8, value: u64) -> Result<()> {
        let Some(slot) = self.registers.get_mut(register as usize) else {
            bail!(
                InvalidData,
                "a step writes register {register}, which this file has not \
                 got"
            )
        };
        *slot = value;
        Ok(())
    }

    /// Answers the next live step after `at`, or refuses a body that runs off.
    fn onward(&mut self, at: u32) -> Result<Went> {
        let next = self.bodies.live_at(Some(at + 1));
        if next.is_none() {
            bail!(InvalidData, "a body ran past its last step")
        }
        self.at = next;
        Ok(Went::On)
    }

    fn land(&mut self, target: Option<u32>) -> Result<Went> {
        let landing = self.bodies.live_at(target);
        if landing.is_none() {
            bail!(InvalidData, "a transfer names a step nothing answers")
        }
        self.at = landing;
        Ok(Went::On)
    }

    fn address(&self, step: &Step) -> Result<usize> {
        let base = self.read(step.regs[1])?;
        let address = base.wrapping_add(step.immediate as u64);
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
                "an access of {width} bytes at {at} leaves the memory it was \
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
                "a store of {width} bytes at {at} leaves the memory it was \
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
const fn holds(kind: Compare, left: u64, right: u64, wide: bool) -> bool {
    if wide {
        match kind {
            Compare::Equal => left == right,
            Compare::Unequal => left != right,
            Compare::SignedBelow => (left as i64) < (right as i64),
            Compare::SignedNotAbove => (left as i64) <= (right as i64),
            Compare::SignedAbove => (left as i64) > (right as i64),
            Compare::SignedNotBelow => (left as i64) >= (right as i64),
            Compare::Below => left < right,
            Compare::NotAbove => left <= right,
            Compare::Above => left > right,
            Compare::NotBelow => left >= right,
        }
    } else {
        let left = left as u32;
        let right = right as u32;
        match kind {
            Compare::Equal => left == right,
            Compare::Unequal => left != right,
            Compare::SignedBelow => (left as i32) < (right as i32),
            Compare::SignedNotAbove => (left as i32) <= (right as i32),
            Compare::SignedAbove => (left as i32) > (right as i32),
            Compare::SignedNotBelow => (left as i32) >= (right as i32),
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
        Ok((self.read(step.regs[1])?, self.read(step.regs[2])?))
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
            let left = self.read(step.regs[0])?;
            let right = match against {
                Against::Register => self.read(step.regs[1])?,
                Against::SignedByte => ((step.aux as u8) as i8) as i64 as u64,
                Against::Byte => u64::from(step.aux),
                Against::SignedWord => (step.aux as i32) as i64 as u64,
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
                if self.depth == 0 {
                    return Ok(Went::Out);
                }
                self.depth -= 1;
                let resumed = self.suspended[self.depth];
                self.stack = resumed.stack;
                self.frames = resumed.frames;
                self.at = Some(resumed.at);
                Ok(Went::On)
            }
            Opcode::Jump => self.land(step.target),
            Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4 => {
                if self.depth == DEPTH {
                    bail!(
                        OutOfMemory,
                        "a call reached deeper than this run may hold"
                    )
                }
                let Some(resume) = self.bodies.live_at(Some(at + 1)) else {
                    bail!(InvalidData, "a call sits at the end of its body")
                };
                self.suspended[self.depth] = Suspended {
                    at: resume,
                    stack: self.stack,
                    frames: self.frames,
                };
                self.depth += 1;
                self.land(step.target)
            }
            Opcode::CallIndirectHost => {
                let arguments = [
                    self.read(0)?,
                    self.read(1)?,
                    self.read(2)?,
                    self.read(3)?,
                ];
                let mut answers = [0_u64; 2];
                let written = host.call(step.aux, &arguments, &mut answers)?;
                for (register, answer) in
                    answers.iter().take(written).enumerate()
                {
                    self.write(register as u8, *answer)?;
                }
                self.onward(at)
            }
            Opcode::BrIf => {
                if self.read(step.regs[0])? != 0 {
                    self.land(step.target)
                } else {
                    self.onward(at)
                }
            }
            Opcode::BrIfNot => {
                if self.read(step.regs[0])? == 0 {
                    self.land(step.target)
                } else {
                    self.onward(at)
                }
            }
            Opcode::BrTable32 => {
                let index = self.read(step.regs[0])? as usize;
                let arms = self.bodies.table(step);
                match arms.get(index) {
                    Some(arm) => self.land(Some(*arm)),
                    None => self.onward(at),
                }
            }
            Opcode::PushFrame => {
                if self.frames == DEPTH {
                    bail!(
                        OutOfMemory,
                        "a frame opened deeper than this run may hold"
                    )
                }
                self.saved[self.frames] = self.stack;
                self.frames += 1;
                self.onward(at)
            }
            Opcode::PopFrame => {
                if self.frames == 0 {
                    bail!(InvalidData, "a frame closed with none open")
                }
                self.frames -= 1;
                self.stack = self.saved[self.frames];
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
                self.write(step.regs[0], self.stack)?;
                self.onward(at)
            }
            Opcode::Xzero => {
                self.write(step.regs[0], 0)?;
                self.onward(at)
            }
            Opcode::Xone => {
                self.write(step.regs[0], 1)?;
                self.onward(at)
            }
            Opcode::Xconst8
            | Opcode::Xconst16
            | Opcode::Xconst32
            | Opcode::Xconst64 => {
                self.write(step.regs[0], step.immediate as u64)?;
                self.onward(at)
            }
            Opcode::Xmov => {
                let value = self.read(step.regs[1])?;
                self.write(step.regs[0], value)?;
                self.onward(at)
            }
            Opcode::XLoad8U32O32 => {
                let bytes = self.load_bytes::<1>(step)?;
                self.write(step.regs[0], u64::from(bytes[0]))?;
                self.onward(at)
            }
            Opcode::XLoad8S32O32 => {
                let bytes = self.load_bytes::<1>(step)?;
                let value = i32::from(bytes[0] as i8) as u32;
                self.write(step.regs[0], u64::from(value))?;
                self.onward(at)
            }
            Opcode::XLoad16LeU32O32 => {
                let bytes = self.load_bytes::<2>(step)?;
                self.write(step.regs[0], u64::from(u16::from_le_bytes(bytes)))?;
                self.onward(at)
            }
            Opcode::XLoad16LeS32O32 => {
                let bytes = self.load_bytes::<2>(step)?;
                let value = i32::from(u16::from_le_bytes(bytes) as i16) as u32;
                self.write(step.regs[0], u64::from(value))?;
                self.onward(at)
            }
            Opcode::XLoad32LeO32 => {
                let bytes = self.load_bytes::<4>(step)?;
                self.write(step.regs[0], u64::from(u32::from_le_bytes(bytes)))?;
                self.onward(at)
            }
            Opcode::XLoad64LeO32 => {
                let bytes = self.load_bytes::<8>(step)?;
                self.write(step.regs[0], u64::from_le_bytes(bytes))?;
                self.onward(at)
            }
            Opcode::XStore8O32 => {
                let value = self.read(step.regs[0])? as u8;
                self.store(step, &[value])?;
                self.onward(at)
            }
            Opcode::XStore16LeO32 => {
                let value = self.read(step.regs[0])? as u16;
                self.store(step, &value.to_le_bytes())?;
                self.onward(at)
            }
            Opcode::XStore32LeO32 => {
                let value = self.read(step.regs[0])? as u32;
                self.store(step, &value.to_le_bytes())?;
                self.onward(at)
            }
            Opcode::XStore64LeO32 => {
                let value = self.read(step.regs[0])?;
                self.store(step, &value.to_le_bytes())?;
                self.onward(at)
            }
            Opcode::XJump | Opcode::CallIndirect => bail!(
                Unsupported,
                "{:?} transfers through an address, and the shaped step form \
                 carries no addresses",
                step.opcode
            ),
            _ => {
                let value = self.computed(step)?;
                self.write(step.regs[0], value)?;
                self.onward(at)
            }
        }
    }

    /// Answers what one arithmetic or logical step writes.
    ///
    /// Every 32-bit family answers a 32-bit value widened by zeroes, which is
    /// what a machine holding a 32-bit result in a 64-bit register does.
    fn computed(&self, step: &Step) -> Result<u64> {
        let wide = |value: u32| u64::from(value);
        Ok(match step.opcode {
            Opcode::Xadd32 => {
                let (left, right) = self.operands(step)?;
                wide((left as u32).wrapping_add(right as u32))
            }
            Opcode::Xadd64 => {
                let (left, right) = self.operands(step)?;
                left.wrapping_add(right)
            }
            Opcode::Xsub32 => {
                let (left, right) = self.operands(step)?;
                wide((left as u32).wrapping_sub(right as u32))
            }
            Opcode::Xsub64 => {
                let (left, right) = self.operands(step)?;
                left.wrapping_sub(right)
            }
            Opcode::XMul32 => {
                let (left, right) = self.operands(step)?;
                wide((left as u32).wrapping_mul(right as u32))
            }
            Opcode::XMul64 => {
                let (left, right) = self.operands(step)?;
                left.wrapping_mul(right)
            }
            Opcode::XBand32 => {
                let (left, right) = self.operands(step)?;
                wide((left as u32) & (right as u32))
            }
            Opcode::XBand64 => {
                let (left, right) = self.operands(step)?;
                left & right
            }
            Opcode::XBor32 => {
                let (left, right) = self.operands(step)?;
                wide((left as u32) | (right as u32))
            }
            Opcode::XBor64 => {
                let (left, right) = self.operands(step)?;
                left | right
            }
            Opcode::XBxor32 => {
                let (left, right) = self.operands(step)?;
                wide((left as u32) ^ (right as u32))
            }
            Opcode::XBxor64 => {
                let (left, right) = self.operands(step)?;
                left ^ right
            }
            Opcode::Xshl32 => {
                let (left, right) = self.operands(step)?;
                wide((left as u32) << (right & 31))
            }
            Opcode::Xshl64 => {
                let (left, right) = self.operands(step)?;
                left << (right & 63)
            }
            Opcode::Xshr32U => {
                let (left, right) = self.operands(step)?;
                wide((left as u32) >> (right & 31))
            }
            Opcode::Xshr64U => {
                let (left, right) = self.operands(step)?;
                left >> (right & 63)
            }
            Opcode::Xshr32S => {
                let (left, right) = self.operands(step)?;
                wide(((left as i32) >> (right & 31)) as u32)
            }
            Opcode::Xshr64S => {
                let (left, right) = self.operands(step)?;
                ((left as i64) >> (right & 63)) as u64
            }
            Opcode::Xrotl32 => {
                let (left, right) = self.operands(step)?;
                wide((left as u32).rotate_left(right as u32 & 31))
            }
            Opcode::Xrotl64 => {
                let (left, right) = self.operands(step)?;
                left.rotate_left(right as u32 & 63)
            }
            Opcode::Xrotr32 => {
                let (left, right) = self.operands(step)?;
                wide((left as u32).rotate_right(right as u32 & 31))
            }
            Opcode::Xrotr64 => {
                let (left, right) = self.operands(step)?;
                left.rotate_right(right as u32 & 63)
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
            Opcode::Xshl32U6 => {
                wide((self.read(step.regs[1])? as u32) << (step.regs[2] & 31))
            }
            Opcode::Xshr32UU6 => {
                wide((self.read(step.regs[1])? as u32) >> (step.regs[2] & 31))
            }
            Opcode::Xshr32SU6 => wide(
                ((self.read(step.regs[1])? as i32) >> (step.regs[2] & 31))
                    as u32,
            ),
            Opcode::Xshl64U6 => self.read(step.regs[1])? << (step.regs[2] & 63),
            Opcode::Xshr64UU6 => {
                self.read(step.regs[1])? >> (step.regs[2] & 63)
            }
            Opcode::Xshr64SU6 => {
                ((self.read(step.regs[1])? as i64) >> (step.regs[2] & 63))
                    as u64
            }
            Opcode::Xadd32U8 | Opcode::Xadd32U32 => wide(
                (self.read(step.regs[1])? as u32)
                    .wrapping_add(self.folded(step) as u32),
            ),
            Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
                self.read(step.regs[1])?.wrapping_add(self.folded(step))
            }
            Opcode::Xsub32U8 | Opcode::Xsub32U32 => wide(
                (self.read(step.regs[1])? as u32)
                    .wrapping_sub(self.folded(step) as u32),
            ),
            Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
                self.read(step.regs[1])?.wrapping_sub(self.folded(step))
            }
            Opcode::Xmul32S8 | Opcode::Xmul32S32 => wide(
                (self.read(step.regs[1])? as u32)
                    .wrapping_mul(self.folded(step) as u32),
            ),
            Opcode::Xmul64S8 | Opcode::Xmul64S32 => {
                self.read(step.regs[1])?.wrapping_mul(self.folded(step))
            }
            Opcode::Xband32S8 | Opcode::Xband32S32 => wide(
                (self.read(step.regs[1])? as u32) & self.folded(step) as u32,
            ),
            Opcode::Xband64S8 | Opcode::Xband64S32 => {
                self.read(step.regs[1])? & self.folded(step)
            }
            Opcode::Xbor32S8 | Opcode::Xbor32S32 => wide(
                (self.read(step.regs[1])? as u32) | self.folded(step) as u32,
            ),
            Opcode::Xbor64S8 | Opcode::Xbor64S32 => {
                self.read(step.regs[1])? | self.folded(step)
            }
            Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => wide(
                (self.read(step.regs[1])? as u32) ^ self.folded(step) as u32,
            ),
            Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => {
                self.read(step.regs[1])? ^ self.folded(step)
            }
            Opcode::Zext8 => u64::from(self.read(step.regs[1])? as u8),
            Opcode::Zext16 => u64::from(self.read(step.regs[1])? as u16),
            Opcode::Zext32 => u64::from(self.read(step.regs[1])? as u32),
            Opcode::Sext8 => (self.read(step.regs[1])? as u8 as i8) as u64,
            Opcode::Sext16 => (self.read(step.regs[1])? as u16 as i16) as u64,
            Opcode::Sext32 => (self.read(step.regs[1])? as u32 as i32) as u64,
            Opcode::Xneg32 => {
                wide((self.read(step.regs[1])? as u32).wrapping_neg())
            }
            Opcode::Xneg64 => self.read(step.regs[1])?.wrapping_neg(),
            Opcode::XBnot32 => wide(!(self.read(step.regs[1])? as u32)),
            Opcode::XBnot64 => !self.read(step.regs[1])?,
            Opcode::XAbs32 => {
                wide((self.read(step.regs[1])? as i32).unsigned_abs())
            }
            Opcode::XAbs64 => (self.read(step.regs[1])? as i64).unsigned_abs(),
            Opcode::Xclz32 => {
                wide((self.read(step.regs[1])? as u32).leading_zeros())
            }
            Opcode::Xclz64 => {
                u64::from(self.read(step.regs[1])?.leading_zeros())
            }
            Opcode::Xctz32 => {
                wide((self.read(step.regs[1])? as u32).trailing_zeros())
            }
            Opcode::Xctz64 => {
                u64::from(self.read(step.regs[1])?.trailing_zeros())
            }
            Opcode::Xpopcnt32 => {
                wide((self.read(step.regs[1])? as u32).count_ones())
            }
            Opcode::Xpopcnt64 => {
                u64::from(self.read(step.regs[1])?.count_ones())
            }
            Opcode::Bswap32 => {
                wide((self.read(step.regs[1])? as u32).swap_bytes())
            }
            Opcode::Bswap64 => self.read(step.regs[1])?.swap_bytes(),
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
            _ => step.immediate as u64,
        }
    }

    fn divided(&self, step: &Step) -> Result<u64> {
        let (left, right) = self.operands(step)?;
        let wide = matches!(
            step.opcode,
            Opcode::XDiv64S
                | Opcode::XDiv64U
                | Opcode::XRem64S
                | Opcode::XRem64U
        );
        let divisor = if wide { right } else { u64::from(right as u32) };
        if divisor == 0 {
            bail!(InvalidData, "a division names a divisor of zero")
        }
        Ok(match step.opcode {
            Opcode::XDiv32S => {
                u64::from(((left as i32).wrapping_div(right as i32)) as u32)
            }
            Opcode::XDiv32U => u64::from((left as u32) / (right as u32)),
            Opcode::XDiv64S => (left as i64).wrapping_div(right as i64) as u64,
            Opcode::XDiv64U => left / right,
            Opcode::XRem32S => {
                u64::from(((left as i32).wrapping_rem(right as i32)) as u32)
            }
            Opcode::XRem32U => u64::from((left as u32) % (right as u32)),
            Opcode::XRem64S => (left as i64).wrapping_rem(right as i64) as u64,
            _ => left % right,
        })
    }

    fn bounded(&self, step: &Step) -> Result<u64> {
        let (left, right) = self.operands(step)?;
        Ok(match step.opcode {
            Opcode::Xmin32U => u64::from((left as u32).min(right as u32)),
            Opcode::Xmax32U => u64::from((left as u32).max(right as u32)),
            Opcode::Xmin32S => {
                u64::from((left as i32).min(right as i32) as u32)
            }
            Opcode::Xmax32S => {
                u64::from((left as i32).max(right as i32) as u32)
            }
            Opcode::Xmin64U => left.min(right),
            Opcode::Xmax64U => left.max(right),
            Opcode::Xmin64S => (left as i64).min(right as i64) as u64,
            _ => (left as i64).max(right as i64) as u64,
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
        Ok(u64::from(holds(kind, left, right, wide)))
    }
}
