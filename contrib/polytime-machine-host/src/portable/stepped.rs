//! A running guest presented as the one trait a stepping backend reads.
//!
//! `polytime-backend-interpret` performs a body over an [`Environment`] and
//! over nothing else, so what a stepping run needs from this crate is never
//! the interpretation. It is a way to present a running guest's two halves,
//! the memory it addresses and the host it reaches, as that one trait.
//!
//! [`Stepped`] is that presentation. It sits beside [`super::memory`] and
//! [`super::hostcall`] because it is made of exactly those two and of nothing
//! above them: `DESIGN.md` settles the direction as
//! `trait Machine<P>: Environment`, so the environment a host guest runs in
//! is this machine's half.
//!
//! It holds no state of its own beyond the register file, because a register
//! file is what [`Environment`] answers and what [`super::memory::Memory`]
//! does not carry.

use ::polyasm_format::syscall::Id;
use ::polytime_core::{
    Result, capability::Capabilities, environment::Environment,
    portable::abi::REGISTER_SET_WIDTH,
};
use ::wasm_direct_core::error::{bail, error};

use crate::{
    consts::{PORTABLE_STACK_BASE, PORTABLE_STACK_BYTES},
    fixed::FixedMemory,
    portable::{hostcall::PortableHost, memory::Memory},
};

/// A running guest presented as the one trait the stepping loop reads.
///
/// The two borrows are what a run already holds, so nothing is copied and the
/// adapter lives exactly as long as the invocation it serves.
pub struct Stepped<'a, M, H> {
    /// The geometry the stepping loop reads before it takes its first step.
    capabilities: Capabilities,

    /// What the guest reaches for a host operation.
    host: &'a mut H,

    /// What the guest addresses.
    memory: &'a mut Memory<M>,

    /// The register file, which [`Memory`] does not carry and
    /// [`Environment`] must answer.
    registers: [u64; REGISTER_SET_WIDTH],
}

impl<'a, M, H> Stepped<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Opens an adapter over one invocation's memory and host.
    ///
    /// The stack window is stated here rather than read from the memory,
    /// because the stepping loop takes its first stack pointer from
    /// [`Capabilities::windows`] and the private stack's base and length are
    /// this crate's own constants.
    #[inline]
    pub fn new(
        memory: &'a mut Memory<M>,
        host: &'a mut H,
        capabilities: Capabilities,
    ) -> Self {
        let mut capabilities = capabilities;
        capabilities.windows.stack_base = PORTABLE_STACK_BASE;
        capabilities.windows.stack_bytes = stack_bytes();
        Self {
            capabilities,
            host,
            memory,
            registers: [0; REGISTER_SET_WIDTH],
        }
    }

    /// Places one argument in the register the ABI names.
    ///
    /// Answers `Err` rather than growing the file, because the width of a
    /// register file is the machine's own statement and an argument that does
    /// not fit is a caller's error and not a machine's.
    #[inline]
    pub fn place(&mut self, index: usize, value: u64) -> Result<()> {
        let Some(slot) = self.registers.get_mut(index) else {
            bail!(InvalidInput, "an argument names register {index}")
        };
        *slot = value;
        Ok(())
    }

    /// Answers one register the caller placed an argument in, or reads a
    /// result from.
    #[inline]
    pub fn register(&self, index: usize) -> Option<u64> {
        self.registers.get(index).copied()
    }
}

impl<M, H> Environment for Stepped<'_, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Answers one host operation through the provider this run is armed
    /// with.
    ///
    /// The ordinal is narrowed to the one byte a `.poly` spells an operation
    /// in, and an ordinal that is not one of them is refused here rather than
    /// reaching a provider that would have to refuse it again.
    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize> {
        let Some(id) = u8::try_from(ordinal).ok().and_then(Id::from_byte)
        else {
            bail!(InvalidInput, "no host operation is spelled {ordinal}")
        };
        let Some(slot) = answers.first_mut() else {
            bail!(InvalidInput, "a host call is given nowhere to answer")
        };
        let answered = self
            .host
            .call(id, arguments, self.memory, None)
            .map_err(|failure| {
                error!(InvalidData, "a host operation refused: {failure}")
            })?;
        *slot = answered;
        Ok(1)
    }

    /// Answers the geometry this invocation runs under.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    /// Refuses, because the stepping loop owns the call.
    ///
    /// It keeps its own frame stack and enters a callee by walking into that
    /// body, so serving an entry here would run one body twice, once by the
    /// loop and once by this. The refusal is the statement that the loop owns
    /// the call, which is the whole reason it needs no machine.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "the stepping loop enters record {record} itself, and an \
             environment that entered it too would run it twice"
        )
    }

    /// Answers the linear window the guest addresses from zero.
    ///
    /// Borrowed straight out of the fixed allocation rather than rebuilt from
    /// a base and a length: [`FixedMemory`] already answers the one mapping
    /// it is built over, so nothing here has to restate its extent and
    /// there is no pointer arithmetic to get wrong.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.memory.linear_mut().as_mut_slice()
    }

    /// Answers the guest register file.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }
}

/// The private stack's length, as the window field spells it.
///
/// [`PORTABLE_STACK_BYTES`] is a `usize` because it sizes an allocation, and
/// the window field is a `u64` because a guest address is one. The conversion
/// is lossless by the widths this machine is built for and is spelled rather
/// than cast.
#[inline]
fn stack_bytes() -> u64 {
    ::wasm_direct_core::primitive::BigPrimitive::from_usize(
        PORTABLE_STACK_BYTES,
    )
}
