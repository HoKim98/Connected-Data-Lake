extern crate alloc;

use alloc::{format, vec, vec::Vec};

use crate::{
    capability::{AnalysisHints, CapabilityReport, FunctionAnalyzer},
    cost::{
        Cost, CostModel, PaperIndis2026, Placement, PlacementPlanner, Workload,
    },
    environment::PlacementEnvironment,
    error::{Error, ErrorKind, Result},
    graph::{
        BasicBlock, BlockId, Function, Instruction, MemoryAddress, Operand,
        Register, Signature, Terminator, ValueType,
    },
};

/// One independently executable basic-block subgraph.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Region {
    block: BlockId,
    inputs: Vec<Register>,
    outputs: Vec<Register>,
    function: Function,
    report: CapabilityReport,
    placement: Placement,
    terminator: Terminator,
}

impl Region {
    /// Returns the original basic-block index.
    #[inline]
    pub const fn block(&self) -> BlockId {
        self.block
    }

    /// Returns the original registers read before the region defines them.
    #[inline]
    pub fn inputs(&self) -> &[Register] {
        &self.inputs
    }

    /// Returns original registers that must be merged into the host frame.
    #[inline]
    pub fn outputs(&self) -> &[Register] {
        &self.outputs
    }

    /// Returns the closed, register-remapped subgraph used by emitters.
    #[inline]
    pub const fn function(&self) -> &Function {
        &self.function
    }

    /// Returns the subgraph capability proof report.
    #[inline]
    pub const fn report(&self) -> &CapabilityReport {
        &self.report
    }

    /// Returns the selected execution placement.
    #[inline]
    pub const fn placement(&self) -> &Placement {
        &self.placement
    }

    /// Returns host-side control flow evaluated after output merging.
    #[inline]
    pub const fn terminator(&self) -> &Terminator {
        &self.terminator
    }
}

/// A complete graph-unit offload plan for one function.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphPlan {
    entry: BlockId,
    regions: Vec<Region>,
}

impl GraphPlan {
    /// Returns the original entry block.
    #[inline]
    pub const fn entry(&self) -> BlockId {
        self.entry
    }

    /// Returns reachable regions in original block order.
    #[inline]
    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    /// Finds the region for an original block.
    #[inline]
    pub fn region(&self, block: BlockId) -> Option<&Region> {
        self.regions
            .binary_search_by_key(&block, Region::block)
            .ok()
            .map(|index| &self.regions[index])
    }
}

/// Partitions a CFG into closed block subgraphs and places each independently.
#[derive(Copy, Clone, Debug, Default)]
pub struct GraphPartitioner;

impl GraphPartitioner {
    /// Produces a deterministic per-block offload and Wasm-fallback plan.
    pub fn plan(
        &self,
        function: &Function,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
    ) -> Result<GraphPlan> {
        self.plan_with_context_and_cost(
            function,
            hints,
            model,
            workload,
            environment,
            None,
            &PaperIndis2026,
        )
    }

    /// Produces a plan for a concrete fixed guest-memory size.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_with_memory(
        &self,
        function: &Function,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        memory_pages: u32,
    ) -> Result<GraphPlan> {
        self.plan_with_context_and_cost(
            function,
            hints,
            model,
            workload,
            environment,
            Some(memory_pages),
            &PaperIndis2026,
        )
    }

    /// Produces a graph plan using a caller-selected cost equation.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_with_cost<C>(
        &self,
        function: &Function,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
    ) -> Result<GraphPlan>
    where
        C: Cost + ?Sized,
    {
        self.plan_with_context_and_cost(
            function,
            hints,
            model,
            workload,
            environment,
            None,
            cost,
        )
    }

    /// Produces a memory-aware plan using a caller-selected cost equation.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_with_memory_and_cost<C>(
        &self,
        function: &Function,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        memory_pages: u32,
        cost: &C,
    ) -> Result<GraphPlan>
    where
        C: Cost + ?Sized,
    {
        self.plan_with_context_and_cost(
            function,
            hints,
            model,
            workload,
            environment,
            Some(memory_pages),
            cost,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_with_context_and_cost<C>(
        &self,
        function: &Function,
        hints: AnalysisHints,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        memory_pages: Option<u32>,
        cost: &C,
    ) -> Result<GraphPlan>
    where
        C: Cost + ?Sized,
    {
        let whole = analyze(function, hints, memory_pages)?;
        let live = Liveness::analyze(function, &whole)?;
        let mut regions = Vec::new();
        for (block, source) in function.blocks.iter().enumerate() {
            let block = block as BlockId;
            if !whole.cfg().is_reachable(block) {
                continue;
            }
            let inputs = live.inputs(block);
            let outputs = live.outputs(block);
            let kernel = close_region(function, block, inputs, &outputs)?;
            let report = analyze(&kernel, hints, memory_pages)?;
            let placement = PlacementPlanner.plan_with_environment_and_cost(
                &report,
                model,
                workload,
                environment,
                cost,
            )?;
            regions.push(Region {
                block,
                inputs: registers(inputs),
                outputs: registers(outputs),
                function: kernel,
                report,
                placement,
                terminator: source.terminator.clone(),
            });
        }
        Ok(GraphPlan {
            entry: function.entry,
            regions,
        })
    }
}

fn analyze(
    function: &Function,
    hints: AnalysisHints,
    memory_pages: Option<u32>,
) -> Result<CapabilityReport> {
    match memory_pages {
        Some(memory_pages) => {
            FunctionAnalyzer.analyze_with_memory(function, hints, memory_pages)
        }
        None => FunctionAnalyzer.analyze(function, hints),
    }
}

struct Liveness {
    defined: Vec<Vec<bool>>,
    live_in: Vec<Vec<bool>>,
    live_out: Vec<Vec<bool>>,
    terminator_inputs: Vec<Vec<bool>>,
}

impl Liveness {
    fn analyze(function: &Function, report: &CapabilityReport) -> Result<Self> {
        let blocks = function.blocks.len();
        let registers = function.registers.len();
        let mut defined = vec![vec![false; registers]; blocks];
        let mut used = vec![vec![false; registers]; blocks];
        let mut terminator_inputs = vec![vec![false; registers]; blocks];
        for (block, source) in function.blocks.iter().enumerate() {
            for instruction in &source.instructions {
                instruction.visit_inputs(|register| {
                    let register = register as usize;
                    if !defined[block][register] {
                        used[block][register] = true;
                    }
                });
                instruction.visit_outputs(|register| {
                    defined[block][register as usize] = true;
                });
            }
            source.terminator.visit_inputs(|register| {
                let register = register as usize;
                terminator_inputs[block][register] = true;
                if !defined[block][register] {
                    used[block][register] = true;
                }
            });
        }

        let mut live_in = used.clone();
        let mut live_out = vec![vec![false; registers]; blocks];
        loop {
            let mut changed = false;
            for block in (0..blocks).rev() {
                if !report.cfg().is_reachable(block as BlockId) {
                    continue;
                }
                let mut output = vec![false; registers];
                for &successor in report.cfg().successors(block as BlockId) {
                    union(&mut output, &live_in[successor as usize]);
                }
                let mut input = used[block].clone();
                for register in 0..registers {
                    input[register] |=
                        output[register] && !defined[block][register];
                }
                changed |= output != live_out[block] || input != live_in[block];
                live_out[block] = output;
                live_in[block] = input;
            }
            if !changed {
                break;
            }
        }
        Ok(Self {
            defined,
            live_in,
            live_out,
            terminator_inputs,
        })
    }

    #[inline]
    fn inputs(&self, block: BlockId) -> &[bool] {
        &self.live_in[block as usize]
    }

    fn outputs(&self, block: BlockId) -> Vec<bool> {
        let block = block as usize;
        self.defined[block]
            .iter()
            .zip(&self.live_out[block])
            .zip(&self.terminator_inputs[block])
            .map(|((&defined, &live), &terminator)| {
                defined && (live || terminator)
            })
            .collect()
    }
}

fn union(output: &mut [bool], input: &[bool]) {
    for (output, &input) in output.iter_mut().zip(input) {
        *output |= input;
    }
}

fn registers(bits: impl AsRef<[bool]>) -> Vec<Register> {
    bits.as_ref()
        .iter()
        .enumerate()
        .filter_map(|(register, &present)| {
            present.then_some(register as Register)
        })
        .collect()
}

struct RegisterMap<'a> {
    source: &'a [ValueType],
    mapped: Vec<Option<Register>>,
    types: Vec<ValueType>,
}

impl<'a> RegisterMap<'a> {
    fn new(source: &'a [ValueType]) -> Self {
        Self {
            source,
            mapped: vec![None; source.len()],
            types: Vec::new(),
        }
    }

    fn insert(&mut self, register: Register) -> Result<Register> {
        if let Some(mapped) = self.mapped[register as usize] {
            return Ok(mapped);
        }
        let mapped = Register::try_from(self.types.len())
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        self.types.push(self.source[register as usize]);
        self.mapped[register as usize] = Some(mapped);
        Ok(mapped)
    }

    fn get(&self, register: Register) -> Result<Register> {
        self.mapped[register as usize]
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))
    }
}

fn close_region(
    function: &Function,
    block: BlockId,
    inputs: &[bool],
    outputs: &[bool],
) -> Result<Function> {
    let source = &function.blocks[block as usize];
    let input_registers = registers(inputs);
    let output_registers = registers(outputs);
    let mut map = RegisterMap::new(&function.registers);
    for &register in &input_registers {
        map.insert(register)?;
    }
    for instruction in &source.instructions {
        let mut error = None;
        instruction.visit_outputs(|register| {
            if error.is_none() {
                error = map.insert(register).err();
            }
        });
        if let Some(error) = error {
            return Err(error);
        }
    }
    let instructions = source
        .instructions
        .iter()
        .map(|instruction| remap_instruction(instruction, &map))
        .collect::<Result<Vec<_>>>()?;
    let returns = output_registers
        .iter()
        .map(|&register| map.get(register))
        .collect::<Result<Vec<_>>>()?;
    let signature = Signature {
        params: input_registers
            .iter()
            .map(|&register| function.registers[register as usize])
            .collect(),
        returns: output_registers
            .iter()
            .map(|&register| function.registers[register as usize])
            .collect(),
    };
    Ok(Function::from_verified_parts(
        format!("{}__block_{block}", function.name),
        signature,
        map.types,
        vec![BasicBlock::new(instructions, Terminator::Return(returns))],
        0,
        function.runtime_hints.clone(),
        function.call_contracts(),
    ))
}

fn remap_instruction(
    instruction: &Instruction,
    map: &RegisterMap<'_>,
) -> Result<Instruction> {
    let register = |register| map.get(register);
    let operand = |operand| match operand {
        Operand::Register(value) => register(value).map(Operand::Register),
        Operand::Immediate(value) => Ok(Operand::Immediate(value)),
    };
    let address = |address| match address {
        MemoryAddress::Register {
            base,
            offset,
            upper_bound,
        } => Ok(MemoryAddress::Register {
            base: register(base)?,
            offset,
            upper_bound,
        }),
        value => Ok(value),
    };
    Ok(match instruction {
        Instruction::Nop => Instruction::Nop,
        Instruction::Const { dst, value } => Instruction::Const {
            dst: register(*dst)?,
            value: *value,
        },
        Instruction::Move { dst, src } => Instruction::Move {
            dst: register(*dst)?,
            src: register(*src)?,
        },
        Instruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => Instruction::Unary {
            operator: *operator,
            ty: *ty,
            dst: register(*dst)?,
            src: register(*src)?,
        },
        Instruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => Instruction::Binary {
            operator: *operator,
            ty: *ty,
            dst: register(*dst)?,
            lhs: operand(*lhs)?,
            rhs: operand(*rhs)?,
        },
        Instruction::Compare {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => Instruction::Compare {
            operator: *operator,
            ty: *ty,
            dst: register(*dst)?,
            lhs: operand(*lhs)?,
            rhs: operand(*rhs)?,
        },
        Instruction::Select {
            ty,
            dst,
            condition,
            when_true,
            when_false,
        } => Instruction::Select {
            ty: *ty,
            dst: register(*dst)?,
            condition: register(*condition)?,
            when_true: register(*when_true)?,
            when_false: register(*when_false)?,
        },
        Instruction::Load {
            ty,
            width,
            dst,
            address: source,
        } => Instruction::Load {
            ty: *ty,
            width: *width,
            dst: register(*dst)?,
            address: address(*source)?,
        },
        Instruction::Store {
            width,
            address: source,
            src,
        } => Instruction::Store {
            width: *width,
            address: address(*source)?,
            src: register(*src)?,
        },
        Instruction::Atomic {
            operator,
            width,
            dst,
            address: source,
            src,
            expected,
        } => Instruction::Atomic {
            operator: *operator,
            width: *width,
            dst: register(*dst)?,
            address: address(*source)?,
            src: register(*src)?,
            expected: expected.map(register).transpose()?,
        },
        Instruction::Call {
            function,
            args,
            results,
        } => Instruction::Call {
            function: *function,
            args: args
                .iter()
                .copied()
                .map(register)
                .collect::<Result<Vec<_>>>()?,
            results: results
                .iter()
                .copied()
                .map(register)
                .collect::<Result<Vec<_>>>()?,
        },
        Instruction::Syscall {
            number,
            args,
            results,
        } => Instruction::Syscall {
            number: *number,
            args: args
                .iter()
                .copied()
                .map(register)
                .collect::<Result<Vec<_>>>()?,
            results: results
                .iter()
                .copied()
                .map(register)
                .collect::<Result<Vec<_>>>()?,
        },
        Instruction::MemoryGrow { dst, pages } => Instruction::MemoryGrow {
            dst: register(*dst)?,
            pages: register(*pages)?,
        },
        Instruction::MemorySize { dst } => Instruction::MemorySize {
            dst: register(*dst)?,
        },
        Instruction::HeapAlloc { dst, bytes } => Instruction::HeapAlloc {
            dst: register(*dst)?,
            bytes: register(*bytes)?,
        },
    })
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use super::{GraphPartitioner, close_region};
    use crate::{
        capability::{AnalysisHints, Capability},
        cost::{CostModel, ExecutionCost, TargetCost, TransferCost, Workload},
        environment::PlacementEnvironment,
        graph::{
            BasicBlock, BinaryOperator, Function, Immediate, Instruction,
            MemoryAddress, MemoryUpperBound, MemoryWidth, Operand, Signature,
            Terminator, ValueType,
        },
        lower::lower_module,
        target::{NativeArchitecture, Target},
    };

    fn cost(target: Target, ns_per_query: u64) -> TargetCost {
        TargetCost {
            target,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query,
            },
        }
    }

    #[test]
    fn independently_places_float_and_integer_subgraphs() {
        let mut function = Function::new(
            "mixed",
            Signature {
                params: vec![],
                returns: vec![ValueType::I64],
            },
        );
        function.registers.extend([ValueType::F32, ValueType::I64]);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Const {
                dst: 0,
                value: Immediate::F32(0x3f80_0000),
            }],
            Terminator::Jump(1),
        ));
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::Add,
                ty: ValueType::I64,
                dst: 1,
                lhs: Operand::Immediate(Immediate::I64(19)),
                rhs: Operand::Immediate(Immediate::I64(23)),
            }],
            Terminator::Return(vec![1]),
        ));

        let mut model = CostModel::new(cost(Target::Wasm, 10)).unwrap();
        model.insert(cost(Target::Ebpf, 1));
        let plan = GraphPartitioner
            .plan(
                &function,
                AnalysisHints::default(),
                &model,
                Workload::queries(1),
                &PlacementEnvironment::local(),
            )
            .unwrap();

        assert_eq!(plan.regions().len(), 2);
        assert_eq!(plan.regions()[0].placement().target, Target::Wasm);
        assert_eq!(plan.regions()[1].placement().target, Target::Ebpf);
        assert!(!plan.regions()[0].report().proves(Capability::Ebpf));
        assert!(plan.regions()[1].inputs().is_empty());
        assert_eq!(plan.regions()[1].outputs(), &[1]);
        assert_eq!(
            plan.region(1).unwrap().function().name,
            String::from("mixed__block_1")
        );
    }

    #[test]
    fn partition_preserves_memory_upper_bound_proof() {
        let upper_bound = MemoryUpperBound::new(65_532);
        let mut function = Function::new(
            "bounded",
            Signature {
                params: vec![ValueType::U64],
                returns: vec![ValueType::U32],
            },
        );
        function.registers.push(ValueType::U32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Load {
                ty: ValueType::U32,
                width: MemoryWidth::U32,
                dst: 1,
                address: MemoryAddress::Register {
                    base: 0,
                    offset: 0,
                    upper_bound: Some(upper_bound),
                },
            }],
            Terminator::Return(vec![1]),
        ));
        let region =
            close_region(&function, 0, &[true, false], &[false, true]).unwrap();
        let Instruction::Load { address, .. } =
            &region.blocks[0].instructions[0]
        else {
            panic!("expected load");
        };
        assert_eq!(
            *address,
            MemoryAddress::Register {
                base: 0,
                offset: 0,
                upper_bound: Some(upper_bound),
            }
        );
    }

    #[test]
    fn memory_context_preserves_native_placement() {
        let mut function = Function::new(
            "fixed",
            Signature {
                params: vec![],
                returns: vec![ValueType::U64],
            },
        );
        function.registers.push(ValueType::U64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Load {
                ty: ValueType::U64,
                width: MemoryWidth::U64,
                dst: 0,
                address: MemoryAddress::Fixed(0),
            }],
            Terminator::Return(vec![0]),
        ));
        let native = Target::Native(NativeArchitecture::current().unwrap());
        let mut model = CostModel::new(cost(Target::Wasm, 10)).unwrap();
        model.insert(cost(native.clone(), 1));
        let environment = PlacementEnvironment::local();
        let unknown = GraphPartitioner
            .plan(
                &function,
                AnalysisHints::default(),
                &model,
                Workload::queries(1),
                &environment,
            )
            .unwrap();
        let fixed = GraphPartitioner
            .plan_with_memory(
                &function,
                AnalysisHints::default(),
                &model,
                Workload::queries(1),
                &environment,
                1,
            )
            .unwrap();
        assert_eq!(unknown.regions()[0].placement().target, Target::Wasm);
        assert_eq!(fixed.regions()[0].placement().target, native);
        assert_eq!(fixed.regions()[0].report().memory_pages(), Some(1));
    }

    #[test]
    fn verified_calls_retain_the_mandatory_wasm_fallback() {
        let mut module = polyasm::Module::new(1);
        module.push_function(polyasm::Function::new(
            "callee",
            vec![],
            Some(polyasm::ValueType::I32),
            vec![polyasm::ValueType::I32],
            vec![
                polyasm::Instruction::constant(polyasm::ValueType::I32, 0, 7),
                polyasm::Instruction::return_(polyasm::ValueType::I32, 0),
            ],
        ));
        let entry = module.push_function(polyasm::Function::new(
            "caller",
            vec![],
            Some(polyasm::ValueType::I32),
            vec![polyasm::ValueType::I32],
            vec![
                polyasm::Instruction::call(polyasm::ValueType::I32, 0, 0, 0, 0),
                polyasm::Instruction::return_(polyasm::ValueType::I32, 0),
            ],
        ));
        module.set_entry(entry);
        let graph = lower_module(&module).unwrap();
        let model = CostModel::new(cost(Target::Wasm, 1)).unwrap();
        let plan = GraphPartitioner
            .plan(
                &graph.functions[1],
                AnalysisHints::default(),
                &model,
                Workload::queries(1),
                &PlacementEnvironment::local(),
            )
            .unwrap();
        assert_eq!(plan.regions()[0].placement().target, Target::Wasm);
        assert!(plan.regions()[0].report().proves(Capability::Wasm));
    }

    #[test]
    fn loop_liveness_reaches_a_fixed_point() {
        let mut function = Function::new(
            "loop",
            Signature {
                params: vec![ValueType::I32],
                returns: vec![ValueType::I32],
            },
        );
        function.registers.push(ValueType::I32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Move { dst: 1, src: 0 }],
            Terminator::Jump(1),
        ));
        function.blocks.push(
            BasicBlock::new(
                vec![Instruction::Binary {
                    operator: BinaryOperator::Sub,
                    ty: ValueType::I32,
                    dst: 1,
                    lhs: Operand::Register(1),
                    rhs: Operand::Immediate(Immediate::I32(1)),
                }],
                Terminator::Branch {
                    condition: 1,
                    when_true: 1,
                    when_false: 2,
                },
            )
            .with_loop_bound(8),
        );
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![1])));
        let model = CostModel::new(cost(Target::Wasm, 1)).unwrap();
        let plan = GraphPartitioner
            .plan(
                &function,
                AnalysisHints::default(),
                &model,
                Workload::queries(1),
                &PlacementEnvironment::local(),
            )
            .unwrap();

        assert_eq!(plan.region(1).unwrap().inputs(), &[1]);
        assert_eq!(plan.region(1).unwrap().outputs(), &[1]);
        assert_eq!(plan.region(2).unwrap().inputs(), &[1]);
    }
}
