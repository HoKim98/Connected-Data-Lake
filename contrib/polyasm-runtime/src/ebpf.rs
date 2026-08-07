extern crate alloc;

use alloc::{vec, vec::Vec};
use core::fmt;

use polyasm_compiler::{
    AnalysisHints,
    cost::{
        Cost, CostModel, ExecutionCost, PaperIndis2026, TargetCost,
        TransferCost, Workload,
    },
    emit::{EbpfProgramKind, UserEbpfEmitter},
    environment::PlacementEnvironment,
    graph::Function,
    target::Target,
};

use crate::{
    error::{Error, ErrorKind, Result},
    hybrid::{ExecutionScope, HybridExecutor, RegionContext, RegionExecutor},
    memory::GuestMemory,
    syscall::Host,
    value::Value,
};

#[path = "ebpf_isa.rs"]
mod isa;

#[path = "ebpf_kernel.rs"]
mod kernel;

#[path = "ebpf_machine.rs"]
mod machine;

use self::machine::{Machine, validate_code};

const USER_EBPF_NS_PER_INSTRUCTION: u64 = 1;
const WASM_NS_PER_INSTRUCTION: u64 = 4;

/// Executes standard raw eBPF against one caller-owned fixed memory window.
///
/// The program receives the window base in `r1`, its exact length in `r2`,
/// and a fixed 512-byte frame in `r10`. The executor never grows memory and
/// never exposes PolyASM's eDMA/ePipe helper ABI to raw programs.
#[derive(Copy, Clone, Debug, Default)]
pub struct EbpfFixedMemoryExecutor;

impl EbpfFixedMemoryExecutor {
    /// Executes `code` with access limited to `memory[..input_len]`.
    pub fn execute<M>(
        &self,
        code: &[u8],
        memory: &mut M,
        input_len: usize,
    ) -> Result<u64>
    where
        M: GuestMemory,
    {
        let mut host = crate::UnsupportedHost;
        Machine::conformance(
            code,
            RegionContext {
                host: &mut host,
                memory,
            },
            0,
            input_len,
        )?
        .run()
    }
}

/// A no-std coordinator for verified PolyASM eBPF and XDP regions.
///
/// User-space programs are cached as raw `struct bpf_insn` bytes and use only
/// the canonical fixed-memory eDMA/ePipe helper ABI emitted by
/// [`UserEbpfEmitter`]. Linux-kernel scope instead uses a strict verifier/JIT
/// object and never enters the user-space machine. Unsupported hosted loaders
/// and all no-std kernel scopes fail closed into the exact Wasm fallback.
pub struct EbpfUserSpaceExecutor {
    cache: Vec<CachedProgram>,
    emission_count: u64,
    kernel_execution_count: u64,
}

struct CachedProgram {
    block: u32,
    code: Vec<u8>,
    function: Function,
    kind: EbpfProgramKind,
}

impl EbpfUserSpaceExecutor {
    /// Creates an empty verified-program cache.
    #[inline]
    pub const fn new() -> Self {
        Self {
            cache: Vec::new(),
            emission_count: 0,
            kernel_execution_count: 0,
        }
    }

    /// Returns the number of distinct emitted graph regions.
    #[inline]
    pub fn cached_programs(&self) -> usize {
        self.cache.len()
    }

    /// Returns successful user-space eBPF emissions performed by this executor.
    #[inline]
    pub const fn emission_count(&self) -> u64 {
        self.emission_count
    }

    /// Returns successful strict Linux verifier/JIT executions.
    #[inline]
    pub const fn kernel_execution_count(&self) -> u64 {
        self.kernel_execution_count
    }

    fn compile(
        &mut self,
        region: &polyasm_compiler::Region,
        kind: EbpfProgramKind,
    ) -> Result<usize> {
        if let Some(index) = self.cache.iter().position(|program| {
            program.block == region.block()
                && program.function == *region.function()
                && program.kind == kind
        }) {
            return Ok(index);
        }
        let code = UserEbpfEmitter.emit(region.function()).map_err(|_| {
            Error::new(
                ErrorKind::UnsupportedInstruction,
                u32::MAX,
                region.block(),
            )
        })?;
        validate_code(&code, region.block())?;
        self.cache.push(CachedProgram {
            block: region.block(),
            code,
            function: region.function().clone(),
            kind,
        });
        self.emission_count = self.emission_count.saturating_add(1);
        Ok(self.cache.len() - 1)
    }
}

impl Default for EbpfUserSpaceExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl<H, M> HybridExecutor<H, M, EbpfUserSpaceExecutor>
where
    H: Host,
    M: GuestMemory,
{
    /// Plans eligible regions for user-space eBPF and retains exact Wasm
    /// fallbacks for every other region.
    pub fn new_user_ebpf(
        module: &polyasm::Module,
        memory: M,
        host: H,
    ) -> Result<Self> {
        Self::new_user_ebpf_with_cost(module, memory, host, &PaperIndis2026)
    }

    /// Plans user-space eBPF regions with a caller-selected cost equation.
    pub fn new_user_ebpf_with_cost<C>(
        module: &polyasm::Module,
        memory: M,
        host: H,
        cost: &C,
    ) -> Result<Self>
    where
        C: Cost + ?Sized,
    {
        let model = user_ebpf_cost_model(module)?;
        Self::with_parts_and_cost(
            module,
            memory,
            host,
            EbpfUserSpaceExecutor::new(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
            cost,
        )
    }
}

impl fmt::Debug for EbpfUserSpaceExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EbpfUserSpaceExecutor")
            .field("cached_programs", &self.cache.len())
            .field("emission_count", &self.emission_count)
            .field("kernel_execution_count", &self.kernel_execution_count)
            .finish()
    }
}

impl RegionExecutor for EbpfUserSpaceExecutor {
    fn invoke(
        &mut self,
        scope: ExecutionScope,
        region: &polyasm_compiler::Region,
        inputs: &[Value],
        context: RegionContext<'_>,
    ) -> Result<Vec<Value>> {
        let kind = match region.placement().target {
            Target::Ebpf => EbpfProgramKind::Ebpf,
            Target::Xdp => EbpfProgramKind::Xdp,
            _ => return unsupported(region.block()),
        };
        if !inputs.is_empty() || !region.function().signature.params.is_empty()
        {
            return unsupported(region.block());
        }
        let result = match scope {
            ExecutionScope::LinuxKernel => {
                let result =
                    kernel::execute(kind, region.function(), region.block())?;
                self.kernel_execution_count =
                    self.kernel_execution_count.saturating_add(1);
                result
            }
            ExecutionScope::UserSpace => {
                let cached = self.compile(region, kind)?;
                let code = &self.cache[cached].code;
                Machine::new(code, context, region.block())?.run()?
            }
            _ => return unsupported(region.block()),
        };
        match region.function().signature.returns.as_slice() {
            [] => Ok(Vec::new()),
            [ty] if !ty.is_float() => {
                Ok(vec![Value::from_bits(crate::wasm::value_type(*ty), result)])
            }
            _ => unsupported(region.block()),
        }
    }
}

fn unsupported(block: u32) -> Result<Vec<Value>> {
    Err(Error::new(
        ErrorKind::UnsupportedInstruction,
        u32::MAX,
        block,
    ))
}

fn user_ebpf_cost_model(module: &polyasm::Module) -> Result<CostModel> {
    let invalid = Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX);
    let instructions = module
        .functions()
        .iter()
        .try_fold(0_u64, |total, function| {
            let instructions = u64::try_from(function.code().len()).ok()?;
            total.checked_add(instructions)
        })
        .ok_or(invalid)?
        .max(1);
    let mut model = CostModel::new(target_cost(
        Target::Wasm,
        instructions
            .checked_mul(WASM_NS_PER_INSTRUCTION)
            .ok_or(invalid)?,
    ))
    .map_err(|_| invalid)?;
    model.insert(target_cost(
        Target::Ebpf,
        instructions
            .checked_mul(USER_EBPF_NS_PER_INSTRUCTION)
            .ok_or(invalid)?,
    ));
    Ok(model)
}

fn target_cost(target: Target, ns_per_query: u64) -> TargetCost {
    TargetCost {
        target,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query,
        },
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use polyasm::{
        Function as BytecodeFunction, Instruction as BytecodeInstruction,
        Module, Syscall, ValueType,
    };
    use polyasm_compiler::{
        emit::UserEbpfEmitter,
        graph::{
            BasicBlock, Function, Immediate, Instruction, MemoryAddress,
            MemoryWidth, Signature, Terminator, ValueType as GraphValueType,
        },
    };

    use super::Machine;
    use crate::{
        ErrorKind, GuestMemory, HybridExecutor, LinearMemory, LoopbackHost,
        RegionContext, UnsupportedHost, edma_epipe_hello,
    };

    const MESSAGE: &[u8] = b"Hello, PolyASM!\n";

    #[test]
    fn executes_fixed_memory_edma_epipe_hello_as_user_ebpf() {
        let module = edma_epipe_hello();
        let memory = LinearMemory::new(1).unwrap();
        let host = LoopbackHost::new(1, 1, crate::PAGE_SIZE).unwrap();
        let mut executor =
            HybridExecutor::new_user_ebpf(&module, memory, host).unwrap();

        assert_eq!(executor.invoke_entry(&[]), Ok(vec![]));
        assert_eq!(executor.host_mut().output(), MESSAGE);
        assert_eq!(
            &executor.memory().as_slice()[32..32 + MESSAGE.len()],
            MESSAGE
        );
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.last_stats().fallback_regions, 0);
        assert_eq!(executor.region_executor().cached_programs(), 1);
        assert_eq!(executor.region_executor().emission_count(), 1);
    }

    #[test]
    fn kernel_scope_never_enters_the_userspace_machine_when_unavailable() {
        let mut module = Module::new(1);
        module.push_function(BytecodeFunction::new(
            "multiply",
            vec![],
            Some(ValueType::U64),
            vec![ValueType::U64; 3],
            vec![
                BytecodeInstruction::constant(ValueType::U64, 0, 6),
                BytecodeInstruction::constant(ValueType::U64, 1, 7),
                BytecodeInstruction::binary(
                    polyasm::Opcode::Mul,
                    ValueType::U64,
                    2,
                    0,
                    1,
                ),
                BytecodeInstruction::return_(ValueType::U64, 2),
            ],
        ));
        let mut executor = HybridExecutor::new_user_ebpf(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![crate::Value::u64(42)]));
        assert_eq!(executor.last_stats().offloaded_regions, 0);
        assert_eq!(executor.last_stats().fallback_regions, 1);
        assert_eq!(executor.region_executor().cached_programs(), 0);
        assert_eq!(executor.region_executor().emission_count(), 0);
        assert_eq!(executor.region_executor().kernel_execution_count(), 0);
    }

    #[test]
    fn writes_host_syscall_results_to_the_encoded_destination() {
        let mut function = Function::new(
            "result",
            Signature {
                params: vec![],
                returns: vec![GraphValueType::U64],
            },
        );
        function.registers.extend([GraphValueType::U64; 4]);
        function.blocks.push(BasicBlock::new(
            vec![
                Instruction::Const {
                    dst: 0,
                    value: Immediate::U64(1),
                },
                Instruction::Const {
                    dst: 1,
                    value: Immediate::U64(0),
                },
                Instruction::Const {
                    dst: 2,
                    value: Immediate::U64(3),
                },
                Instruction::Syscall {
                    number: Syscall::EpipeSend as u16,
                    args: vec![0, 1, 2],
                    results: vec![3],
                },
            ],
            Terminator::Return(vec![3]),
        ));
        let code = UserEbpfEmitter.emit(&function).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        memory.as_mut_slice()[..3].copy_from_slice(b"bpf");
        let mut host = LoopbackHost::new(1, 1, 8).unwrap();
        let result = Machine::new(
            &code,
            RegionContext {
                host: &mut host,
                memory: &mut memory,
            },
            0,
        )
        .unwrap()
        .run();
        assert_eq!(result, Ok(3));
        assert_eq!(host.output(), b"bpf");
    }

    #[test]
    fn rejects_out_of_bounds_user_helper_memory() {
        let mut function = Function::new("bounds", Signature::default());
        function.registers.push(GraphValueType::U64);
        function.blocks.push(BasicBlock::new(
            vec![
                Instruction::Const {
                    dst: 0,
                    value: Immediate::U64(7),
                },
                Instruction::Store {
                    width: MemoryWidth::U64,
                    address: MemoryAddress::Fixed(u32::MAX),
                    src: 0,
                },
            ],
            Terminator::Return(vec![]),
        ));
        let code = UserEbpfEmitter.emit(&function).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        let mut host = UnsupportedHost;
        let error = Machine::new(
            &code,
            RegionContext {
                host: &mut host,
                memory: &mut memory,
            },
            0,
        )
        .unwrap()
        .run()
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MemoryOutOfBounds);
    }
}

#[cfg(test)]
#[path = "ebpf_conformance.rs"]
mod conformance;
