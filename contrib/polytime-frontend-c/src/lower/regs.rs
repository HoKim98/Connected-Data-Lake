//! The register file and the frame one record is lowered against.
//!
//! PolyASM's register set is part of the IR, not of any machine, so choosing
//! which register carries which C object is this frontend's work and not
//! something deferred to a backend. The policy is one paragraph long.
//!
//! * `x0` answers a record's result and carries its first argument.
//! * [`crate::Options::first_temporary`] upward are temporaries, taken from the
//!   **top downward** so that the low registers an argument list wants are the
//!   last ones a temporary claims, and an ordinary call therefore moves its
//!   arguments into place without a single collision.
//! * [`crate::Options::address_register`] is kept back so that an address never
//!   competes with the value stored through it.
//! * [`crate::global::CALLEE_SAVED`] carries a C local for the whole of a
//!   record, which is what makes a local survive a call: those are exactly the
//!   registers PolyASM's frame-save spellings can name.
//! * The stack pointer is [`::polytime_core::portable::abi::STACK_POINTER`] and
//!   nothing here ever allocates it.
//!
//! A temporary is never live across a call, because a call may write every
//! register below the saved bank. [`Registers::live`] answers which are held
//! at any moment and the call lowering spills exactly those into the frame's
//! spill area, so the rule is enforced there.

use ::alloc::vec::Vec;
use ::polyasm_format::register::Register;
use ::polytime_core::portable::abi::STACK_POINTER;
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{Options, consts::REGISTER_BYTES, global::CALLEE_SAVED};

/// The two banks a PolyASM value can be held in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Bank {
    /// The integer and address bank.
    Integer,

    /// The floating bank.
    Floating,
}

impl Bank {
    /// Answers which of the two spill areas this bank uses.
    #[inline]
    #[must_use]
    pub const fn ordinal(self) -> u32 {
        match self {
            Self::Integer => 0,
            Self::Floating => 1,
        }
    }
}

/// One bank's free list.
#[derive(Clone, Debug, Default)]
struct Pool {
    free: Vec<Register>,
    held: Vec<Register>,
}

impl Pool {
    /// Builds a pool over a half-open register range.
    ///
    /// Half-open because `last` is the first register the pool must not touch,
    /// the banks are adjacent, so an inclusive bound here would hand out the
    /// neighbour's first register.
    #[inline]
    fn new(first: Register, last: u8) -> Self {
        Self {
            free: Register::EVERY
                .iter()
                .copied()
                .filter(|register| {
                    register.number() >= first.number()
                        && register.number() < last
                })
                .collect(),
            held: Vec::new(),
        }
    }

    /// Takes the highest free register.
    ///
    /// `pop` from a sorted vector, so allocation is O(1) and the register
    /// handed out is the one least recently released, which keeps a short-lived
    /// temporary from immediately reusing a register a nearby step still reads
    /// in the emitted text.
    ///
    /// `None`, because running out is a lowering decision
    /// the caller turns into its own diagnostic with the site attached.
    #[inline]
    fn take(&mut self) -> Option<Register> {
        let register = self.free.pop()?;
        self.held.push(register);
        Some(register)
    }

    /// Returns a register to the pool, ignoring one that is never taken.
    ///
    /// Silently, because release is called on paths that may not have
    /// allocated, an expression that folded to a constant never took a
    /// register, and making every such path track that would put the
    /// bookkeeping in the caller.
    ///
    /// The free list is re-sorted so [`Pool::take`] keeps handing out the
    /// highest, which is what makes allocation order reproducible across
    /// runs.
    fn release(&mut self, register: Register) {
        let Some(position) =
            self.held.iter().position(|held| *held == register)
        else {
            return;
        };
        self.held.remove(position);
        self.free.push(register);
        self.free.sort_unstable();
    }
}

/// The register file one record is lowered against.
#[derive(Clone, Debug)]
pub struct Registers {
    integer: Pool,
    floating: Pool,
    saved: Vec<Register>,
    taken_locals: usize,
    address: Register,
    first: Register,
    /// The register number the portable ABI gives the stack pointer.
    ///
    /// Held rather than narrowed at every use: the ABI declares it as a
    /// `usize` and an operand byte carries a `u8`, so the one narrowing is
    /// done once in [`Registers::new`], where a register the file cannot
    /// address is a refusal, and never a truncation.
    stack: Register,
    width: u8,
}

impl Registers {
    /// Opens a file under the given choices.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the choices name a register the set does not have
    /// or leave no temporary at all.
    pub fn new(options: &Options) -> Result<Self> {
        if options.temporary_registers == 0 {
            bail!(
                InvalidInput,
                "a record cannot be lowered with no temporary register",
            )
        }
        let last = options
            .first_temporary
            .number()
            .checked_add(options.temporary_registers)
            .filter(|last| *last <= STACK_POINTER.number());
        let Some(last) = last else {
            bail!(
                InvalidInput,
                "the temporaries would reach the stack pointer",
            )
        };
        if options.address_register.number() < last
            || options.address_register.number() >= STACK_POINTER.number()
        {
            bail!(
                InvalidInput,
                "the address register overlaps the temporaries or the stack",
            )
        }
        Ok(Self {
            integer: Pool::new(options.first_temporary, last),
            floating: Pool::new(options.first_temporary, last),
            saved: Vec::new(),
            taken_locals: 0,
            address: options.address_register,
            first: options.first_temporary,
            stack: STACK_POINTER,
            width: options.temporary_registers,
        })
    }

    /// Selects the bank's pool.
    ///
    /// The two banks are separate pools rather than one because a register
    /// number means a different register in each: integer three and float
    /// three are unrelated, and a shared pool would leak one bank's
    /// pressure into the other.
    #[inline]
    fn pool(&mut self, bank: Bank) -> &mut Pool {
        match bank {
            Bank::Integer => &mut self.integer,
            Bank::Floating => &mut self.floating,
        }
    }

    /// Takes one temporary of the named bank.
    ///
    /// # Errors
    ///
    /// Answers `Err` where every temporary is held, which is a C expression
    /// nested deeper than the file is wide.
    pub fn take(&mut self, bank: Bank) -> Result<Register> {
        match self.pool(bank).take() {
            None => bail!(
                OutOfMemory,
                "the expression needs more temporaries than the file has",
            ),
            Some(register) => Ok(register),
        }
    }

    /// Gives one temporary back.
    ///
    /// A register that is never taken (a local's home, or a register a caller
    /// borrowed rather than owned) is ignored, so a caller may release
    /// unconditionally.
    #[inline]
    pub fn release(&mut self, bank: Bank, register: Register) {
        self.pool(bank).release(register);
    }

    /// Answers every temporary held, in both banks.
    ///
    /// This is the set a call spills, and it is answered rather than tracked
    /// by the caller because only the file knows it.
    #[must_use]
    pub fn live(&self) -> Vec<(Bank, Register)> {
        let mut answer = Vec::with_capacity(
            self.integer.held.len() + self.floating.held.len(),
        );
        answer.extend(
            self.integer
                .held
                .iter()
                .map(|register| (Bank::Integer, *register)),
        );
        answer.extend(
            self.floating
                .held
                .iter()
                .map(|register| (Bank::Floating, *register)),
        );
        answer
    }

    /// Takes the home of one register-resident local.
    ///
    /// A record that reaches no call takes its locals out of the temporary
    /// pool instead of the saved bank, because nothing can clobber them and
    /// a saved register would cost the record a save and a restore it has no
    /// use for. The pool keeps two temporaries back so that a binary
    /// operator still has somewhere to work.
    ///
    /// Answers `None` where the bank it drew from is used up, which is a
    /// record with more locals than the set can carry; the caller gives that
    /// local a frame slot instead, so this is not a refusal.
    pub fn home(
        &mut self,
        limit: u8,
        bank: Bank,
        leaf: bool,
    ) -> Option<Register> {
        if leaf {
            let pool = self.pool(bank);
            if pool.free.len() <= 2 {
                return None;
            }
            return pool.free.pop();
        }
        let ceiling = usize::from(limit).min(CALLEE_SAVED.len());
        if self.taken_locals >= ceiling {
            return None;
        }
        let register = *CALLEE_SAVED.get(self.taken_locals)?;
        self.taken_locals += 1;
        self.saved.push(register);
        Some(register)
    }

    /// Answers the mask of saved registers this record must preserve.
    ///
    /// PolyASM's frame-save spellings take one bit per register of the saved
    /// bank counted from its base, so the mask is built from
    /// [`crate::global::CALLEE_SAVED`] and never from a bare number.
    #[must_use]
    pub fn saved_mask(&self) -> u32 {
        let base = CALLEE_SAVED[0].number();
        let mut mask = 0_u32;
        for register in &self.saved {
            mask |= 1 << u32::from(register.number() - base);
        }
        mask
    }

    /// Answers whether this record holds any local in the saved bank.
    #[inline]
    #[must_use]
    pub fn saves(&self) -> bool {
        !self.saved.is_empty()
    }

    /// Answers the register an address is computed in.
    #[inline]
    #[must_use]
    pub const fn address(&self) -> Register {
        self.address
    }

    /// Answers the stack pointer.
    ///
    /// Read off the file rather than narrowed here, because the narrowing is
    /// a refusal [`Registers::new`] makes.
    #[inline]
    #[must_use]
    pub const fn stack(&self) -> Register {
        self.stack
    }

    /// Answers the lowest register a temporary can be.
    #[inline]
    #[must_use]
    pub const fn first(&self) -> Register {
        self.first
    }

    /// Answers how many temporaries the file carries, which is how many
    /// spill slots each bank of a frame needs.
    #[inline]
    #[must_use]
    pub const fn width(&self) -> u8 {
        self.width
    }
}

/// Where one record's frame puts what.
///
/// The spill area comes first so that its offsets never move when a local is
/// added, which keeps a spill and its reload spelled the same whatever the
/// rest of the record proves to need.
#[derive(Clone, Debug)]
pub struct Frame {
    first: Register,
    slots: u32,
    spill_bytes: u32,
    used: u32,
    alignment: u32,
}

impl Frame {
    /// Opens a frame whose spill area holds one slot per temporary of each
    /// bank.
    #[must_use]
    pub fn new(registers: &Registers, options: &Options) -> Self {
        let slots = u32::from(registers.width());
        let spill_bytes = slots * 2 * REGISTER_BYTES;
        Self {
            first: registers.first(),
            slots,
            spill_bytes,
            used: spill_bytes,
            alignment: options.frame_alignment.max(1),
        }
    }

    /// Reserves one object and answers its offset from the stack pointer.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the frame would exceed what a `StackAlloc32`
    /// operand can name.
    pub fn place(&mut self, bytes: u32, align: u32) -> Result<u32> {
        let align = align.max(1);
        let Some(padded) = self.used.checked_next_multiple_of(align) else {
            bail!(OutOfMemory, "the record's frame overflowed")
        };
        let Some(next) = padded.checked_add(bytes.max(1)) else {
            bail!(OutOfMemory, "the record's frame overflowed")
        };
        self.used = next;
        Ok(padded)
    }

    /// Answers the offset one temporary's spill slot sits at.
    ///
    /// Keyed by the register and its bank rather than by an order of
    /// spilling, so a register spilled from two places lands in the same slot
    /// both times and a reload never has to remember which spill it undoes.
    #[must_use]
    #[inline]
    pub fn spill(&self, bank: Bank, register: Register) -> Option<u32> {
        let index =
            u32::from(register.number().checked_sub(self.first.number())?);
        if index >= self.slots {
            return None;
        }
        Some((bank.ordinal() * self.slots + index) * REGISTER_BYTES)
    }

    /// Answers how many bytes the record allocates, rounded up.
    #[must_use]
    #[inline]
    pub fn bytes(&self) -> u32 {
        self.used.next_multiple_of(self.alignment)
    }

    /// Answers whether anything but the spill area is placed.
    #[inline]
    #[must_use]
    pub const fn occupied(&self) -> bool {
        self.used > self.spill_bytes
    }
}
