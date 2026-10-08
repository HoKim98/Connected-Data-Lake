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
//! It holds no state of its own beyond the two register files, because a
//! register file is what [`Environment`] answers and what
//! [`super::memory::Memory`] does not carry.

use ::core::num::NonZeroUsize;
use ::polyasm_format::syscall::Id;
use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::{Calling, Environment, Ranged, VectorFile, Vectors},
    geometry::{stack_base_for, stack_bytes},
    portable::{
        abi::{
            Arguments, Entered, FLOATING_REGISTERS, REGISTER_SET_WIDTH,
            RegisterFile, ResultRegister, initialize_arguments,
            initialize_capture_arguments,
        },
        decode::Function,
        error::Result as PortableResult,
    },
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::BigPrimitive,
};

use crate::{
    fixed::FixedMemory,
    portable::{
        hostcall::PortableHost,
        memory::{Memory, PortableGuestMemory},
    },
};

/// A running guest presented as the one trait the stepping loop reads.
///
/// The two borrows are what a run holds, so nothing is copied and the
/// adapter lives exactly as long as the invocation it serves.
pub struct Stepped<'a, M, H> {
    /// The geometry the stepping loop reads before it takes its first step.
    capabilities: Capabilities,

    /// What the guest reaches for a host operation.
    host: &'a mut H,

    /// What the guest addresses.
    memory: &'a mut Memory<M>,

    /// The floating register file, which the integer file is not.
    ///
    /// A separate bank and never the integer one at the same number: a step
    /// naming `f3` and a step naming `r3` name different registers, and an
    /// environment that answered one file for both would let a float written
    /// by one step be read as an integer by the next.
    floating: [u64; FLOATING_REGISTERS],

    /// Sixteen bytes per register for the portable vector instructions.
    vector: [u8; 16 * REGISTER_SET_WIDTH],

    /// The register file, which [`Memory`] does not carry and
    /// [`Environment`] must answer.
    registers: [u64; REGISTER_SET_WIDTH],

    /// Host placement for a complete, independently proved callee.
    offloader: Option<&'a mut dyn FnMut(
        u32,
        u32,
        &mut Memory<M>,
        &mut [u64; REGISTER_SET_WIDTH],
    ) -> Result<bool>>,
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
    /// [`Capabilities::windows`], and the private stack's base and length are
    /// what this run's host answered rather than what this build wrote down.
    ///
    /// A host that states no stack leaves the window exactly as the caller
    /// handed it over: this is where a window is narrowed to what the host
    /// lends, and never where one is invented for a host that lends nothing.
    #[inline]
    pub fn opened_over(
        memory: &'a mut Memory<M>,
        host: &'a mut H,
        capabilities: Capabilities,
    ) -> Self {
        let mut capabilities = capabilities;
        if let Some(base) = stack_base_for(memory.layout().pointer_width())
            && let Some(bytes) = stack_bytes()
        {
            capabilities.windows.stack_base = base;
            capabilities.windows.stack_bytes = u64::from_usize(bytes);
        }
        Self {
            capabilities,
            floating: [0; FLOATING_REGISTERS],
            vector: [0; 16 * REGISTER_SET_WIDTH],
            host,
            memory,
            registers: [0; REGISTER_SET_WIDTH],
            offloader: None,
        }
    }

    /// Arms record entry with the host's placement decision.
    #[inline]
    pub fn with_offloader(
        mut self,
        offloader: &'a mut dyn FnMut(
            u32,
            u32,
            &mut Memory<M>,
            &mut [u64; REGISTER_SET_WIDTH],
        ) -> Result<bool>,
    ) -> Self {
        self.offloader = Some(offloader);
        self
    }

    /// Lands one call's arguments in the registers the ABI names for them,
    /// and answers where that call will leave its result.
    ///
    /// Both halves are [`::polytime_core::portable::abi`]'s and neither is
    /// restated here. A caller that placed arguments by position would land a
    /// float in an integer register and a narrow argument with its upper bits
    /// still on it, and the guest would answer confidently and wrongly rather
    /// than refuse; the classification, the canonicalisation and the register
    /// ceilings are one statement so that every lane entering a guest gives it
    /// the same inputs.
    ///
    /// The site every refusal names is this body's entry, because that is the
    /// furthest the machine got: nothing has been stepped yet.
    #[inline]
    pub fn initialize(
        &mut self,
        function: &Function,
        args: &[u64],
    ) -> PortableResult<ResultRegister> {
        let result = ResultRegister::of(Entered {
            function,
            entry: function.start,
        })?;
        initialize_arguments(Arguments {
            entered: Entered {
                function,
                entry: function.start,
            },
            args,
            registers: &mut self.registers,
            floating: &mut self.floating,
        })?;
        Ok(result)
    }

    /// Land a captured constructor call carrying a hidden first sret pointer.
    pub fn initialize_capture(
        &mut self,
        function: &Function,
        args: &[u64],
    ) -> PortableResult<ResultRegister> {
        let entered = Entered { function, entry: function.start };
        let result = ResultRegister::of(entered)?;
        initialize_capture_arguments(Arguments {
            entered, args,
            registers: &mut self.registers,
            floating: &mut self.floating,
        })?;
        Ok(result)
    }

    /// Reads back what the entered call left, out of the file its declared
    /// result names.
    #[inline]
    pub fn result(&self, register: ResultRegister) -> PortableResult<u64> {
        register.read(RegisterFile {
            registers: &self.registers,
            floating: &self.floating,
        })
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
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        let Calling {
            ordinal,
            arguments,
            answers,
        } = calling;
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
                error!(InvalidData, "host operation {id:?} with {arguments:?} refused: {failure}")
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

    #[inline]
    fn runtime_work(
        &mut self,
        opcode: ::polyasm_format::executable::Opcode,
        operand: u64,
    ) -> Result<u64> {
        self.host.runtime_work(opcode, operand, None).map_err(|refused| {
            ::wasm_direct_core::error::error!(
                Unsupported,
                "`{opcode:?}` is refused by the host: {refused:?}"
            )
        })
    }

    fn offload(&mut self, record: u32, source_pc: u32) -> Result<bool> {
        match self.offloader.as_mut() {
            Some(offloader) => offloader(record, source_pc, self.memory, &mut self.registers),
            None => Ok(false),
        }
    }

    /// Answers the linear window the guest addresses from zero.
    ///
    /// Borrowed straight out of the fixed allocation rather than rebuilt from
    /// a base and a length: [`FixedMemory`] answers the one mapping
    /// it is built over, so nothing here has to restate its extent and
    /// there is no pointer arithmetic to get wrong.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.memory.linear_mut().as_mut_slice()
    }

    /// Answers whichever of this instance's two extents the address names.
    ///
    /// [`Memory`] already decides this for every other reader of a guest
    /// address, and it is the only thing that can: the private stack is a
    /// separate allocation that the guest names at the top of its own address
    /// space, so which extent an address belongs to is a fact about this
    /// instance and never about the address. Deciding it again here would be
    /// a second opinion, and a stepping loop that held one would disagree
    /// with the compiled lane about where a frame lives.
    ///
    /// No site is passed, because a refusal is answered as absence and the
    /// step that asked names its own place when it reports one.
    #[inline]
    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        let Ranged { at, len } = ranged;
        self.memory.read(at, len, None).ok()
    }

    /// Mutably answers whichever of the two extents the address names, for
    /// the reason [`Self::read_at`] answers the reading half.
    ///
    /// The refusal is named on its way out rather than dropped. The trait
    /// answers an absence and that is the whole of what a caller can read,
    /// but the memory answered a kind — past the window, or inside a span the
    /// image marked non-writable — and a build carrying tracing is the one
    /// place that kind can still be said. `polytime-backend-interpret` asks
    /// the reading half and rebuilds the same distinction for the message it
    /// refuses with, so this is not that answer restated: it is the memory's
    /// own, before anything downstream had to infer it.
    #[inline]
    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        let Ranged { at, len } = ranged;
        match self.memory.write(at, len, None) {
            Ok(cells) => Some(cells),
            Err(_refused) => {
                #[cfg(feature = "tracing")]
                ::tracing::debug!(
                    address = at,
                    len,
                    kind = ?_refused.kind(),
                    "a stepped write is refused",
                );
                None
            }
        }
    }

    /// Answers the guest register file.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Answers the guest's floating register file, which this machine carries.
    ///
    /// Presence and not absence, because the host machine has a floating bank
    /// and a run over it is entered with float arguments placed in that bank.
    /// The default absence would make every float step refuse as a file this
    /// environment does not carry, which would be this adapter's answer and
    /// never the machine's.
    #[inline]
    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floating)
    }

    #[inline]
    fn vectors(&mut self) -> Option<Vectors<'_>> {
        Vectors::try_whole_registers(VectorFile {
            file: &mut self.vector,
            width: NonZeroUsize::new(16).expect("vector register width"),
        })
    }
}

#[cfg(test)]
mod tests {
    use ::polyasm_format::{
        executable::{AbiParam, ScalarType},
        ir::Attributes,
    };
    use ::polytime_core::portable::{decode::Function, error::ErrorKind};
    use ::wasm_direct_core::page::PAGE_SIZE;

    use super::*;
    use crate::portable::{hostcall::UnsupportedPortableHost, memory::Memory};

    /// One body declaring exactly the parameters and results named.
    fn function(params: &[AbiParam], returns: &[AbiParam]) -> Function {
        Function {
            architecture: None,
            attributes: Attributes::NONE,
            first: 0,
            count: 1,
            name: ::alloc::string::String::new(),
            params: params.to_vec(),
            record: 7,
            returns: returns.to_vec(),
            start: 11,
        }
    }

    #[test]
    fn an_entered_call_lands_each_argument_in_the_bank_its_type_names() {
        let mut memory =
            Memory::clearing([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;
        let mut stepped = Stepped::opened_over(
            &mut memory,
            &mut host,
            Capabilities::default(),
        );
        let declared = function(
            &[
                AbiParam::normal(ScalarType::I64),
                AbiParam::normal(ScalarType::F64),
                AbiParam::normal(ScalarType::I32),
            ],
            &[AbiParam::normal(ScalarType::F64)],
        );

        let result = stepped
            .initialize(&declared, &[5, 9, 0x1_0000_0007])
            .unwrap();

        assert_eq!(stepped.registers[0], 5);
        assert_eq!(stepped.registers[1], 7);
        assert_eq!(stepped.floating[0], 9);
        assert_eq!(stepped.registers[2], 0);
        stepped.floating[0] = 13;
        stepped.registers[0] = 21;
        assert_eq!(stepped.result(result).unwrap(), 13);
    }

    #[test]
    fn an_argument_count_the_body_never_declared_is_refused() {
        let mut memory =
            Memory::clearing([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;
        let mut stepped = Stepped::opened_over(
            &mut memory,
            &mut host,
            Capabilities::default(),
        );
        let declared = function(&[AbiParam::normal(ScalarType::I64)], &[]);

        assert_eq!(
            stepped.initialize(&declared, &[1, 2]).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn a_body_returning_nothing_answers_nothing_and_not_register_zero() {
        let mut memory =
            Memory::clearing([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;
        let mut stepped = Stepped::opened_over(
            &mut memory,
            &mut host,
            Capabilities::default(),
        );
        let declared = function(&[], &[]);

        let result = stepped.initialize(&declared, &[]).unwrap();
        stepped.registers[0] = 0xdead_beef;

        assert_eq!(stepped.result(result).unwrap(), 0);
    }

    #[test]
    fn the_floating_file_this_machine_carries_is_answered_and_not_absent() {
        let mut memory =
            Memory::clearing([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;
        let mut stepped = Stepped::opened_over(
            &mut memory,
            &mut host,
            Capabilities::default(),
        );

        let file = stepped.floats().unwrap();

        assert_eq!(file.len(), FLOATING_REGISTERS);
    }
}
