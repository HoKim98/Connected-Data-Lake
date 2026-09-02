//! The seat `polytime-interpreter` left behind.
//!
//! That crate carried a switch loop of its own over this crate's `Memory` and
//! `PortableHost`. The switch loop itself is
//! [`::polytime_backend_interpret::step::run`], which performs a body over an
//! [`Environment`] and nothing else, so what was missing here was never the
//! interpretation -- it was a way to present a running guest's two halves,
//! the memory it addresses and the host it reaches, as that one trait.
//!
//! [`Stepped`] is that presentation and holds no state of its own beyond the
//! register file, because a register file is what `Environment` answers and
//! what `Memory` does not carry.
//!
//! Entering a record through [`Environment::enter`] is refused rather than
//! served: the switch loop keeps its own frame stack and enters a callee by
//! walking into that body, so a nested entry here would run one body twice --
//! once by the loop and once by this. Refusing states that the loop owns the
//! call, which is the whole reason it needs no machine.

use ::polytime_backend_interpret::{
    Result as InterpretResult, step::Ran, step::run,
};
use ::polytime_core::{
    Result, capability::Capabilities, environment::Environment,
};
use ::polytime_core::portable::abi::REGISTER_SET_WIDTH;
use ::wasm_direct_core::error::bail;

use crate::{
    consts::{PORTABLE_STACK_BASE, PORTABLE_STACK_BYTES},
    fixed::FixedMemory,
    portable::{hostcall::PortableHost, memory::Memory},
};

/// A running guest presented as the one trait the switch loop reads.
///
/// The two borrows are what a run already holds, so nothing is copied and the
/// adapter lives exactly as long as the invocation it serves.
pub(crate) struct Stepped<'a, M, H> {
    /// What the guest addresses.
    memory: &'a mut Memory<M>,
    /// What the guest reaches for a host operation.
    host: &'a mut H,
    /// The register file, which `Memory` does not carry and `Environment`
    /// must answer.
    registers: [u64; REGISTER_SET_WIDTH],
    /// The geometry the switch loop reads before it takes its first step.
    capabilities: Capabilities,
}

impl<'a, M, H> Stepped<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Opens an adapter over one invocation's memory and host.
    ///
    /// The stack window is stated here rather than read from the memory,
    /// because the switch loop takes its first stack pointer from
    /// [`Capabilities::windows`] and the private stack's base and length are
    /// this crate's own constants.
    pub(crate) fn new(
        memory: &'a mut Memory<M>,
        host: &'a mut H,
        capabilities: Capabilities,
    ) -> Self {
        let mut capabilities = capabilities;
        capabilities.windows.stack_base = PORTABLE_STACK_BASE;
        capabilities.windows.stack_bytes = PORTABLE_STACK_BYTES as u64;
        Self {
            memory,
            host,
            registers: [0; REGISTER_SET_WIDTH],
            capabilities,
        }
    }

    /// Answers one register the caller placed an argument in, or read a
    /// result from.
    pub(crate) fn register(&self, index: usize) -> Option<u64> {
        self.registers.get(index).copied()
    }

    /// Places one argument in the register the ABI names.
    pub(crate) fn place(&mut self, index: usize, value: u64) -> Result<()> {
        let Some(slot) = self.registers.get_mut(index) else {
            bail!(InvalidInput, "an argument names register {index}")
        };
        *slot = value;
        Ok(())
    }

    /// Steps one record until it returns out of it.
    pub(crate) fn step(
        &mut self,
        bodies: &::polytime_backend_interpret::Bodies,
        record: u32,
        options: &::polytime_backend_interpret::options::InterpretOptions,
    ) -> InterpretResult<Ran> {
        run(bodies, record, self, options)
    }
}

impl<M, H> Environment for Stepped<'_, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Answers the geometry this invocation runs under.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    /// Answers the linear window the guest addresses from zero.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        let len = self.memory.linear().len();
        let base = self.memory.linear_mut().linear_base_mut_ptr();
        // SAFETY: `base` and `len` are the one fixed mapping this memory was
        // built over, `FixedMemory` keeps it alive and unmoved for as long as
        // the memory exists, and the borrow answered here is bounded by the
        // borrow of `self`.
        unsafe { ::core::slice::from_raw_parts_mut(base, len) }
    }

    /// Answers the guest register file.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Refuses, because the switch loop owns the call.
    ///
    /// It keeps its own frame stack and enters a callee by walking into that
    /// body, so serving an entry here would run one body twice.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "the stepping loop enters record {record} itself, and an \
             environment that entered it too would run it twice"
        )
    }

    /// Answers one host operation through the provider this run was armed
    /// with.
    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize> {
        let Some(id) = u8::try_from(ordinal)
            .ok()
            .and_then(::polyasm_format::syscall::Id::from_byte)
        else {
            bail!(InvalidInput, "no host operation is spelled {ordinal}")
        };
        let Some(slot) = answers.first_mut() else {
            bail!(InvalidInput, "a host call was given nowhere to answer")
        };
        let len = self.memory.linear().len();
        let base = self.memory.linear_mut().linear_base_mut_ptr();
        // SAFETY: as in `linear`, this is the one fixed mapping the memory
        // was built over and it outlives the call made through it.
        let _ = unsafe { ::core::slice::from_raw_parts_mut(base, len) };
        let answered = self
            .host
            .call(id, arguments, self.memory, u32::MIN, u32::MIN)
            .map_err(|failure| {
                ::wasm_direct_core::error::error!(
                    InvalidData,
                    "a host operation refused: {failure}"
                )
            })?;
        *slot = answered;
        Ok(1)
    }
}
