extern crate alloc;

use alloc::string::String;

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{Function, Module},
};

/// Emits LLVM text exclusively from Cranelift-verified IR.
#[derive(Copy, Clone, Debug, Default)]
pub struct LlvmBridgeEmitter;

impl LlvmBridgeEmitter {
    /// Emits an LLVM textual module without loading or executing LLVM.
    #[inline]
    pub fn emit(&self, module: &Module) -> Result<String> {
        enabled::emit_module(module)
    }

    /// Emits NVVM-compatible LLVM text through the same verified CLIF path.
    pub fn emit_cuda(
        &self,
        function: &Function,
        memory_pages: u32,
    ) -> Result<String> {
        enabled::emit_cuda(function, memory_pages)
    }
}

mod enabled {
    use alloc::{
        collections::{BTreeMap, BTreeSet},
        format,
        string::{String, ToString},
    };
    use core::fmt::Write;

    use cranelift_codegen::ir::{
        Block, Function as ClifFunction, Inst, InstructionData, Opcode, Type,
        Value,
        condcodes::{FloatCC, IntCC},
        types,
    };

    use crate::{
        bridge::{CraneliftBridge, ValidatedClif},
        capability::{AnalysisHints, Capability, FunctionAnalyzer},
        emit::llvm::{Error, ErrorKind, Function, Module, Result},
        graph::{Signature, ValueType},
    };

    const PRELUDE: &str = "; PolyASM verified Cranelift-to-LLVM textual bridge\nsource_filename = \"polyasm\"\n\ndeclare void @llvm.trap()\n\n";

    pub(super) fn emit_module(module: &Module) -> Result<String> {
        if module.functions.is_empty() {
            return Err(Error::new(ErrorKind::EmptyModule));
        }
        if module.memory_pages == 0 {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        let mut output = String::from(PRELUDE);
        for (index, function) in module.functions.iter().enumerate() {
            let clif = CraneliftBridge
                .lower(function, module.memory_pages)
                .map_err(|error| error.at_function(index as u32))?;
            emit_function(index, function, &clif, &mut output)
                .map_err(|error| error.at_function(index as u32))?;
        }
        Ok(output)
    }

    pub(super) fn emit_cuda(
        function: &Function,
        memory_pages: u32,
    ) -> Result<String> {
        let report =
            FunctionAnalyzer.analyze(function, AnalysisHints::default())?;
        if !report.proves(Capability::Accelerator) {
            return Err(Error::new(ErrorKind::TargetIneligible));
        }
        let clif = CraneliftBridge.lower(function, memory_pages)?;
        let mut output = String::from(
            "; PolyASM CUDA artifact translated from verified Cranelift IR\nsource_filename = \"polyasm-cuda\"\ntarget triple = \"nvptx64-nvidia-cuda\"\n\ndeclare void @llvm.trap()\n\n",
        );
        emit_function(0, function, &clif, &mut output)?;
        emit_cuda_kernel(function, &mut output)?;
        Ok(output)
    }

    fn emit_function(
        index: usize,
        graph: &Function,
        validated: &ValidatedClif,
        output: &mut String,
    ) -> Result<()> {
        if !validated.has_hidden_guest_memory() {
            return Err(Error::new(ErrorKind::InvalidSignature));
        }
        write!(
            output,
            "define {} @polyasm_fn_{index}(ptr %polyasm_memory",
            llvm_return_type(&graph.signature.returns)
        )
        .map_err(fmt_error)?;
        for (argument, &ty) in graph.signature.params.iter().enumerate() {
            write!(output, ", {} %arg{argument}", llvm_graph_type(ty))
                .map_err(fmt_error)?;
        }
        output.push_str(") {\n");
        Translator::new(validated.function(), &graph.signature)?
            .emit(output)?;
        output.push_str("}\n\n");
        Ok(())
    }

    fn emit_cuda_kernel(
        function: &Function,
        output: &mut String,
    ) -> Result<()> {
        output.push_str(
            "define ptx_kernel void @polyasm_cuda_kernel(ptr %polyasm_memory",
        );
        for (argument, &ty) in function.signature.params.iter().enumerate() {
            write!(output, ", {} %arg{argument}", llvm_graph_type(ty))
                .map_err(fmt_error)?;
        }
        if !function.signature.returns.is_empty() {
            output.push_str(", ptr %polyasm_result");
        }
        output.push_str(") {\nentry:\n  ");
        let return_type = llvm_return_type(&function.signature.returns);
        if function.signature.returns.is_empty() {
            output.push_str("call void");
        } else {
            write!(output, "%result = call {return_type}")
                .map_err(fmt_error)?;
        }
        output.push_str(" @polyasm_fn_0(ptr %polyasm_memory");
        for (argument, &ty) in function.signature.params.iter().enumerate() {
            write!(output, ", {} %arg{argument}", llvm_graph_type(ty))
                .map_err(fmt_error)?;
        }
        output.push_str(")\n");
        if !function.signature.returns.is_empty() {
            writeln!(
                output,
                "  store {return_type} %result, ptr %polyasm_result, align 1"
            )
            .map_err(fmt_error)?;
        }
        output.push_str(
            "  ret void\n}\n\n!nvvm.annotations = !{!0}\n!0 = !{ptr @polyasm_cuda_kernel, !\"kernel\", i32 1}\n",
        );
        Ok(())
    }

    struct Translator<'a> {
        aliases: BTreeMap<Value, String>,
        clif: &'a ClifFunction,
        pointers: BTreeSet<Value>,
    }

    impl<'a> Translator<'a> {
        fn new(clif: &'a ClifFunction, signature: &Signature) -> Result<Self> {
            let entry = clif
                .layout
                .entry_block()
                .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
            let params = clif.dfg.block_params(entry);
            if params.len() != signature.params.len() + 1 {
                return Err(Error::new(ErrorKind::InvalidSignature));
            }
            let mut aliases = BTreeMap::new();
            let mut pointers = BTreeSet::new();
            aliases.insert(params[0], String::from("%polyasm_memory"));
            pointers.insert(params[0]);
            for (index, &value) in params.iter().skip(1).enumerate() {
                aliases.insert(value, format!("%arg{index}"));
            }
            Ok(Self {
                aliases,
                clif,
                pointers,
            })
        }

        fn emit(mut self, output: &mut String) -> Result<()> {
            let entry = self
                .clif
                .layout
                .entry_block()
                .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
            for block in self.clif.layout.blocks() {
                writeln!(output, "{block}:").map_err(fmt_error)?;
                if block == entry {
                    for (slot, data) in self.clif.sized_stack_slots.iter() {
                        let ty = llvm_slot_type(data.size)?;
                        writeln!(
                            output,
                            "  %{slot} = alloca {ty}, align {}",
                            1_u32 << data.align_shift
                        )
                        .map_err(fmt_error)?;
                    }
                } else if !self.clif.dfg.block_params(block).is_empty() {
                    return Err(Error::new(ErrorKind::UnsupportedOpcode));
                }
                for inst in self.clif.layout.block_insts(block) {
                    self.emit_instruction(block, inst, output)?;
                }
            }
            Ok(())
        }

        fn emit_instruction(
            &mut self,
            block: Block,
            inst: Inst,
            output: &mut String,
        ) -> Result<()> {
            let data = &self.clif.dfg.insts[inst];
            match data {
                InstructionData::NullAry {
                    opcode: Opcode::Nop,
                } => Ok(()),
                InstructionData::UnaryImm {
                    opcode: Opcode::Iconst,
                    imm,
                } => {
                    let result = self.result(inst)?;
                    let ty = self.value_type(result)?;
                    let value = match self.clif.dfg.value_type(result) {
                        types::I8 => (imm.bits() as i8).to_string(),
                        types::I16 => (imm.bits() as i16).to_string(),
                        types::I32 => (imm.bits() as i32).to_string(),
                        types::I64 => imm.bits().to_string(),
                        _ => {
                            return Err(Error::new(
                                ErrorKind::UnsupportedOpcode,
                            ));
                        }
                    };
                    writeln!(output, "  %{result} = add {ty} 0, {value}")
                        .map_err(fmt_error)
                }
                InstructionData::UnaryIeee32 {
                    opcode: Opcode::F32const,
                    imm,
                } => {
                    let result = self.result(inst)?;
                    writeln!(
                        output,
                        "  %{result} = bitcast i32 {} to float",
                        imm.bits()
                    )
                    .map_err(fmt_error)
                }
                InstructionData::UnaryIeee64 {
                    opcode: Opcode::F64const,
                    imm,
                } => {
                    let result = self.result(inst)?;
                    writeln!(
                        output,
                        "  %{result} = bitcast i64 {} to double",
                        imm.bits()
                    )
                    .map_err(fmt_error)
                }
                InstructionData::StackLoad {
                    opcode: Opcode::StackLoad,
                    stack_slot,
                    offset,
                } => {
                    if i32::from(*offset) != 0 {
                        return Err(Error::new(ErrorKind::UnsupportedOpcode));
                    }
                    let result = self.result(inst)?;
                    let ty = self.value_type(result)?;
                    writeln!(
                        output,
                        "  %{result} = load {ty}, ptr %{stack_slot}, align 1"
                    )
                    .map_err(fmt_error)
                }
                InstructionData::StackStore {
                    opcode: Opcode::StackStore,
                    arg,
                    stack_slot,
                    offset,
                } => {
                    if i32::from(*offset) != 0 || self.is_pointer(*arg) {
                        return Err(Error::new(ErrorKind::UnsupportedOpcode));
                    }
                    writeln!(
                        output,
                        "  store {} {}, ptr %{stack_slot}, align 1",
                        self.value_type(*arg)?,
                        self.value_name(*arg)
                    )
                    .map_err(fmt_error)
                }
                InstructionData::Unary { opcode, arg } => {
                    self.emit_unary(inst, *opcode, *arg, output)
                }
                InstructionData::LoadNoOffset {
                    opcode: Opcode::Bitcast,
                    arg,
                    ..
                } => self.emit_bitcast(inst, *arg, output),
                InstructionData::Binary { opcode, args } => {
                    self.emit_binary(inst, *opcode, args, output)
                }
                InstructionData::BinaryImm64 { opcode, arg, imm } => self
                    .emit_binary_imm(inst, *opcode, *arg, imm.bits(), output),
                InstructionData::IntCompare { args, cond, .. } => {
                    self.emit_compare(inst, int_predicate(*cond), args, output)
                }
                InstructionData::IntCompareImm { arg, cond, imm, .. } => self
                    .emit_compare_imm(
                        inst,
                        int_predicate(*cond),
                        *arg,
                        imm.bits(),
                        output,
                    ),
                InstructionData::FloatCompare { args, cond, .. } => self
                    .emit_compare(inst, float_predicate(*cond), args, output),
                InstructionData::Ternary {
                    opcode: Opcode::Select,
                    args,
                } => self.emit_select(inst, args, output),
                InstructionData::Load {
                    opcode: Opcode::Load,
                    arg,
                    offset,
                    ..
                } => self.emit_load(inst, *arg, i32::from(*offset), output),
                InstructionData::Store {
                    opcode: Opcode::Store,
                    args,
                    offset,
                    ..
                } => self.emit_store(inst, args, i32::from(*offset), output),
                InstructionData::Jump {
                    opcode: Opcode::Jump,
                    destination,
                } => {
                    if destination.len(&self.clif.dfg.value_lists) != 0 {
                        return Err(Error::new(ErrorKind::UnsupportedOpcode));
                    }
                    writeln!(
                        output,
                        "  br label %{}",
                        destination.block(&self.clif.dfg.value_lists)
                    )
                    .map_err(fmt_error)
                }
                InstructionData::Brif {
                    opcode: Opcode::Brif,
                    arg,
                    blocks,
                } => {
                    if blocks.iter().any(|target| {
                        target.len(&self.clif.dfg.value_lists) != 0
                    }) {
                        return Err(Error::new(ErrorKind::UnsupportedOpcode));
                    }
                    let ty = self.value_type(*arg)?;
                    writeln!(
                        output,
                        "  %{inst}_condition = icmp ne {ty} {}, 0",
                        self.value_name(*arg)
                    )
                    .map_err(fmt_error)?;
                    writeln!(
                        output,
                        "  br i1 %{inst}_condition, label %{}, label %{}",
                        blocks[0].block(&self.clif.dfg.value_lists),
                        blocks[1].block(&self.clif.dfg.value_lists)
                    )
                    .map_err(fmt_error)
                }
                InstructionData::MultiAry {
                    opcode: Opcode::Return,
                    args,
                } => self.emit_return(
                    block,
                    inst,
                    args.as_slice(&self.clif.dfg.value_lists),
                    output,
                ),
                InstructionData::Trap {
                    opcode: Opcode::Trap,
                    ..
                } => {
                    output
                        .push_str("  call void @llvm.trap()\n  unreachable\n");
                    Ok(())
                }
                _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
            }
        }

        fn emit_unary(
            &mut self,
            inst: Inst,
            opcode: Opcode,
            arg: Value,
            output: &mut String,
        ) -> Result<()> {
            if self.is_pointer(arg) {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let result = self.result(inst)?;
            let source_type = self.value_type(arg)?;
            let result_type = self.value_type(result)?;
            let operation = match opcode {
                Opcode::Bnot => {
                    format!("xor {source_type} {}, -1", self.value_name(arg))
                }
                Opcode::Ineg => {
                    format!("sub {source_type} 0, {}", self.value_name(arg))
                }
                Opcode::Fneg => {
                    format!("fneg {source_type} {}", self.value_name(arg))
                }
                Opcode::Uextend => format!(
                    "zext {source_type} {} to {result_type}",
                    self.value_name(arg)
                ),
                _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
            };
            writeln!(output, "  %{result} = {operation}").map_err(fmt_error)
        }

        fn emit_bitcast(
            &mut self,
            inst: Inst,
            arg: Value,
            output: &mut String,
        ) -> Result<()> {
            if self.is_pointer(arg) {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let result = self.result(inst)?;
            writeln!(
                output,
                "  %{result} = bitcast {} {} to {}",
                self.value_type(arg)?,
                self.value_name(arg),
                self.value_type(result)?
            )
            .map_err(fmt_error)
        }

        fn emit_binary(
            &mut self,
            inst: Inst,
            opcode: Opcode,
            args: &[Value; 2],
            output: &mut String,
        ) -> Result<()> {
            let result = self.result(inst)?;
            if opcode == Opcode::Iadd
                && (self.is_pointer(args[0]) || self.is_pointer(args[1]))
            {
                let (base, offset) = match (
                    self.is_pointer(args[0]),
                    self.is_pointer(args[1]),
                ) {
                    (true, false) => (args[0], args[1]),
                    (false, true) => (args[1], args[0]),
                    _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
                };
                writeln!(
                    output,
                    "  %{result} = getelementptr i8, ptr {}, i64 {}",
                    self.value_name(base),
                    self.value_name(offset)
                )
                .map_err(fmt_error)?;
                self.pointers.insert(result);
                return Ok(());
            }
            if self.is_pointer(args[0]) || self.is_pointer(args[1]) {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let ty = self.value_type(args[0])?;
            let operation = binary_operation(opcode)?;
            let rhs =
                if matches!(opcode, Opcode::Ishl | Opcode::Sshr | Opcode::Ushr)
                {
                    writeln!(
                        output,
                        "  %{result}_shift = and {ty} {}, {}",
                        self.value_name(args[1]),
                        self.clif.dfg.value_type(args[0]).bits() - 1
                    )
                    .map_err(fmt_error)?;
                    format!("%{result}_shift")
                } else {
                    self.value_name(args[1])
                };
            writeln!(
                output,
                "  %{result} = {operation} {ty} {}, {rhs}",
                self.value_name(args[0])
            )
            .map_err(fmt_error)
        }

        fn emit_binary_imm(
            &mut self,
            inst: Inst,
            opcode: Opcode,
            arg: Value,
            immediate: i64,
            output: &mut String,
        ) -> Result<()> {
            let result = self.result(inst)?;
            if opcode == Opcode::IaddImm && self.is_pointer(arg) {
                writeln!(
                    output,
                    "  %{result} = getelementptr i8, ptr {}, i64 {immediate}",
                    self.value_name(arg)
                )
                .map_err(fmt_error)?;
                self.pointers.insert(result);
                return Ok(());
            }
            if self.is_pointer(arg) {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let operation = match opcode {
                Opcode::IaddImm => "add",
                _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
            };
            writeln!(
                output,
                "  %{result} = {operation} {} {}, {immediate}",
                self.value_type(arg)?,
                self.value_name(arg)
            )
            .map_err(fmt_error)
        }

        fn emit_compare(
            &self,
            inst: Inst,
            predicate: (&'static str, &'static str),
            args: &[Value; 2],
            output: &mut String,
        ) -> Result<()> {
            if self.is_pointer(args[0]) || self.is_pointer(args[1]) {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let result = self.result(inst)?;
            let ty = self.value_type(args[0])?;
            writeln!(
                output,
                "  %{result}_predicate = {} {} {ty} {}, {}",
                predicate.0,
                predicate.1,
                self.value_name(args[0]),
                self.value_name(args[1])
            )
            .map_err(fmt_error)?;
            writeln!(output, "  %{result} = zext i1 %{result}_predicate to i8")
                .map_err(fmt_error)
        }

        fn emit_compare_imm(
            &self,
            inst: Inst,
            predicate: (&'static str, &'static str),
            arg: Value,
            immediate: i64,
            output: &mut String,
        ) -> Result<()> {
            if self.is_pointer(arg) {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let result = self.result(inst)?;
            let ty = self.value_type(arg)?;
            writeln!(
                output,
                "  %{result}_predicate = {} {} {ty} {}, {immediate}",
                predicate.0,
                predicate.1,
                self.value_name(arg)
            )
            .map_err(fmt_error)?;
            writeln!(output, "  %{result} = zext i1 %{result}_predicate to i8")
                .map_err(fmt_error)
        }

        fn emit_select(
            &self,
            inst: Inst,
            args: &[Value; 3],
            output: &mut String,
        ) -> Result<()> {
            if args.iter().any(|&value| self.is_pointer(value)) {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let result = self.result(inst)?;
            let condition_type = self.value_type(args[0])?;
            let ty = self.value_type(args[1])?;
            writeln!(
                output,
                "  %{result}_condition = icmp ne {condition_type} {}, 0",
                self.value_name(args[0])
            )
            .map_err(fmt_error)?;
            writeln!(
                output,
                "  %{result} = select i1 %{result}_condition, {ty} {}, {ty} {}",
                self.value_name(args[1]),
                self.value_name(args[2])
            )
            .map_err(fmt_error)
        }

        fn emit_load(
            &self,
            inst: Inst,
            address: Value,
            offset: i32,
            output: &mut String,
        ) -> Result<()> {
            if !self.is_pointer(address) {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            let result = self.result(inst)?;
            let address = self.address(inst, address, offset, output)?;
            writeln!(
                output,
                "  %{result} = load {}, ptr {address}, align 1",
                self.value_type(result)?
            )
            .map_err(fmt_error)
        }

        fn emit_store(
            &self,
            inst: Inst,
            args: &[Value; 2],
            offset: i32,
            output: &mut String,
        ) -> Result<()> {
            if self.is_pointer(args[0]) || !self.is_pointer(args[1]) {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            let address = self.address(inst, args[1], offset, output)?;
            writeln!(
                output,
                "  store {} {}, ptr {address}, align 1",
                self.value_type(args[0])?,
                self.value_name(args[0])
            )
            .map_err(fmt_error)
        }

        fn address(
            &self,
            inst: Inst,
            address: Value,
            offset: i32,
            output: &mut String,
        ) -> Result<String> {
            if offset == 0 {
                return Ok(self.value_name(address));
            }
            let name = format!("%{inst}_address");
            writeln!(
                output,
                "  {name} = getelementptr i8, ptr {}, i64 {offset}",
                self.value_name(address)
            )
            .map_err(fmt_error)?;
            Ok(name)
        }

        fn emit_return(
            &self,
            block: Block,
            inst: Inst,
            values: &[Value],
            output: &mut String,
        ) -> Result<()> {
            match values {
                [] => output.push_str("  ret void\n"),
                [value] => writeln!(
                    output,
                    "  ret {} {}",
                    self.value_type(*value)?,
                    self.value_name(*value)
                )
                .map_err(fmt_error)?,
                values => {
                    let types = values
                        .iter()
                        .map(|&value| self.value_type(value))
                        .collect::<Result<::alloc::vec::Vec<_>>>()?;
                    let aggregate = format!("{{ {} }}", types.join(", "));
                    for (index, &value) in values.iter().enumerate() {
                        let previous = if index == 0 {
                            String::from("poison")
                        } else {
                            format!("%{block}_{inst}_return{}", index - 1)
                        };
                        writeln!(
                            output,
                            "  %{block}_{inst}_return{index} = insertvalue {aggregate} {previous}, {} {}, {index}",
                            types[index],
                            self.value_name(value)
                        )
                        .map_err(fmt_error)?;
                    }
                    writeln!(
                        output,
                        "  ret {aggregate} %{block}_{inst}_return{}",
                        values.len() - 1
                    )
                    .map_err(fmt_error)?;
                }
            }
            Ok(())
        }

        fn result(&self, inst: Inst) -> Result<Value> {
            match self.clif.dfg.inst_results(inst) {
                [result] => Ok(*result),
                _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
            }
        }

        #[inline]
        fn is_pointer(&self, value: Value) -> bool {
            self.pointers.contains(&value)
        }

        fn value_name(&self, value: Value) -> String {
            self.aliases
                .get(&value)
                .cloned()
                .unwrap_or_else(|| format!("%{value}"))
        }

        fn value_type(&self, value: Value) -> Result<&'static str> {
            if self.is_pointer(value) {
                Ok("ptr")
            } else {
                llvm_clif_type(self.clif.dfg.value_type(value))
            }
        }
    }

    fn binary_operation(opcode: Opcode) -> Result<&'static str> {
        match opcode {
            Opcode::Iadd => Ok("add"),
            Opcode::Isub => Ok("sub"),
            Opcode::Imul => Ok("mul"),
            Opcode::Sdiv => Ok("sdiv"),
            Opcode::Udiv => Ok("udiv"),
            Opcode::Srem => Ok("srem"),
            Opcode::Urem => Ok("urem"),
            Opcode::Band => Ok("and"),
            Opcode::Bor => Ok("or"),
            Opcode::Bxor => Ok("xor"),
            Opcode::Ishl => Ok("shl"),
            Opcode::Sshr => Ok("ashr"),
            Opcode::Ushr => Ok("lshr"),
            Opcode::Fadd => Ok("fadd"),
            Opcode::Fsub => Ok("fsub"),
            Opcode::Fmul => Ok("fmul"),
            Opcode::Fdiv => Ok("fdiv"),
            _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
        }
    }

    fn int_predicate(condition: IntCC) -> (&'static str, &'static str) {
        use IntCC as C;
        (
            "icmp",
            match condition {
                C::Equal => "eq",
                C::NotEqual => "ne",
                C::SignedLessThan => "slt",
                C::SignedLessThanOrEqual => "sle",
                C::SignedGreaterThan => "sgt",
                C::SignedGreaterThanOrEqual => "sge",
                C::UnsignedLessThan => "ult",
                C::UnsignedLessThanOrEqual => "ule",
                C::UnsignedGreaterThan => "ugt",
                C::UnsignedGreaterThanOrEqual => "uge",
            },
        )
    }

    fn float_predicate(condition: FloatCC) -> (&'static str, &'static str) {
        use FloatCC as C;
        (
            "fcmp",
            match condition {
                C::Ordered => "ord",
                C::Unordered => "uno",
                C::Equal => "oeq",
                C::NotEqual => "une",
                C::OrderedNotEqual => "one",
                C::UnorderedOrEqual => "ueq",
                C::LessThan => "olt",
                C::LessThanOrEqual => "ole",
                C::GreaterThan => "ogt",
                C::GreaterThanOrEqual => "oge",
                C::UnorderedOrLessThan => "ult",
                C::UnorderedOrLessThanOrEqual => "ule",
                C::UnorderedOrGreaterThan => "ugt",
                C::UnorderedOrGreaterThanOrEqual => "uge",
            },
        )
    }

    macro_rules! llvm_integer_types {
        ($($clif:pat = $size:literal => $llvm:literal),+ $(,)?) => {
            fn llvm_clif_type(ty: Type) -> Result<&'static str> {
                match ty {
                    $($clif => Ok($llvm),)+
                    types::F32 => Ok("float"),
                    types::F64 => Ok("double"),
                    _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
                }
            }

            fn llvm_slot_type(size: u32) -> Result<&'static str> {
                match size {
                    $($size => Ok($llvm),)+
                    _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
                }
            }
        };
    }

    llvm_integer_types! {
        types::I8 = 1 => "i8",
        types::I16 = 2 => "i16",
        types::I32 = 4 => "i32",
        types::I64 = 8 => "i64",
    }

    fn llvm_graph_type(ty: ValueType) -> &'static str {
        match ty {
            ValueType::I32 | ValueType::U32 => "i32",
            ValueType::I64 | ValueType::U64 => "i64",
            ValueType::F32 | ValueType::F64 => {
                super::super::float_type_name(ty)
                    .expect("float scalar has a spelling")
            }
        }
    }

    fn llvm_return_type(types: &[ValueType]) -> String {
        match types {
            [] => String::from("void"),
            [ty] => String::from(llvm_graph_type(*ty)),
            types => {
                let mut output = String::from("{ ");
                for (index, &ty) in types.iter().enumerate() {
                    if index != 0 {
                        output.push_str(", ");
                    }
                    output.push_str(llvm_graph_type(ty));
                }
                output.push_str(" }");
                output
            }
        }
    }

    #[inline]
    fn fmt_error(_: ::core::fmt::Error) -> Error {
        Error::new(ErrorKind::ArithmeticOverflow)
    }
}

#[cfg(all(test, feature = "cranelift"))]
mod tests {
    extern crate std;

    use alloc::vec;
    use std::{
        io::Write,
        process::{Command, Stdio},
        string::String,
    };

    use crate::{
        emit::llvm::LlvmBridgeEmitter,
        graph::{
            BasicBlock, BinaryOperator, Function, Instruction, MemoryAddress,
            MemoryWidth, Module, Operand, Signature, Terminator, UnaryOperator,
            ValueType,
        },
    };

    #[test]
    fn emits_verified_text_without_llvm_execution() {
        let mut function = Function::new("entry", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        let llvm = LlvmBridgeEmitter.emit(&module(function)).unwrap();
        assert!(llvm.contains("verified Cranelift-to-LLVM"));
        assert!(
            llvm.contains("define void @polyasm_fn_0(ptr %polyasm_memory)")
        );
        assert!(!llvm.contains("target triple"));
        validate_with_llvm_as(&llvm);
    }

    #[test]
    fn addresses_only_the_hidden_guest_memory() {
        let mut function = Function::new(
            "load",
            Signature {
                params: vec![],
                returns: vec![ValueType::U32],
            },
        );
        function.registers.push(ValueType::U32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Load {
                order: ::polyasm::ByteOrder::Little,
                ty: ValueType::U32,
                width: MemoryWidth::U32,
                dst: 0,
                address: MemoryAddress::Fixed(4),
            }],
            Terminator::Return(vec![0]),
        ));
        let llvm = LlvmBridgeEmitter.emit(&module(function)).unwrap();
        assert!(llvm.contains("getelementptr i8, ptr %polyasm_memory"));
        assert!(!llvm.contains("inttoptr"));
        validate_with_llvm_as(&llvm);
    }

    #[test]
    fn masks_shifts_and_rejects_dynamic_division() {
        let mut shift = binary(BinaryOperator::ShiftLeft);
        let block = &mut shift.blocks[0];
        if let Instruction::Binary { rhs, .. } = &mut block.instructions[0] {
            *rhs = Operand::Register(1);
        }
        let llvm = LlvmBridgeEmitter.emit(&module(shift)).unwrap();
        assert!(llvm.contains("_shift = and i32"));
        validate_with_llvm_as(&llvm);

        assert!(
            LlvmBridgeEmitter
                .emit(&module(binary(BinaryOperator::DivSigned)))
                .is_err()
        );
    }

    #[test]
    fn emits_nvvm_kernel_through_the_bridge() {
        let mut function = binary(BinaryOperator::Add);
        let block = &mut function.blocks[0];
        if let Instruction::Binary { rhs, .. } = &mut block.instructions[0] {
            *rhs = Operand::Immediate(crate::graph::Immediate::I32(1));
        }
        let llvm = LlvmBridgeEmitter.emit_cuda(&function, 1).unwrap();
        assert!(llvm.contains("target triple = \"nvptx64-nvidia-cuda\""));
        assert!(llvm.contains("define ptx_kernel void @polyasm_cuda_kernel"));
        assert!(llvm.contains("!nvvm.annotations"));
        validate_with_llvm_as(&llvm);
    }

    #[test]
    fn preserves_float_bits_through_clif() {
        let mut function = Function::new(
            "float",
            Signature {
                params: vec![ValueType::F32],
                returns: vec![ValueType::F32],
            },
        );
        function.registers.push(ValueType::F32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::Add,
                ty: ValueType::F32,
                dst: 1,
                lhs: Operand::Register(0),
                rhs: Operand::Immediate(crate::graph::Immediate::F32(
                    1.0_f32.to_bits(),
                )),
            }],
            Terminator::Return(vec![1]),
        ));
        let llvm = LlvmBridgeEmitter.emit(&module(function)).unwrap();
        assert!(llvm.contains("bitcast i32 1065353216 to float"));
        assert!(llvm.contains(" = fadd float "));
        validate_with_llvm_as(&llvm);
    }

    #[test]
    fn emits_typed_reinterpret_through_clif() {
        let mut function = Function::new(
            "reinterpret",
            Signature {
                params: vec![ValueType::F64],
                returns: vec![ValueType::U64],
            },
        );
        function.registers.push(ValueType::U64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Unary {
                operator: UnaryOperator::Reinterpret(::polyasm::ByteOrder::Big),
                ty: ValueType::U64,
                dst: 1,
                src: 0,
            }],
            Terminator::Return(vec![1]),
        ));

        let llvm = LlvmBridgeEmitter.emit(&module(function)).unwrap();
        assert!(llvm.contains(" = bitcast double "));
        assert!(llvm.contains(" to i64"));
        validate_with_llvm_as(&llvm);
    }

    fn binary(operator: BinaryOperator) -> Function {
        let mut function = Function::new(
            "binary",
            Signature {
                params: vec![ValueType::I32, ValueType::I32],
                returns: vec![ValueType::I32],
            },
        );
        function.registers.push(ValueType::I32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator,
                ty: ValueType::I32,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            }],
            Terminator::Return(vec![2]),
        ));
        function
    }

    fn module(function: Function) -> Module {
        Module {
            functions: vec![function],
            entry: Some(0),
            memory_pages: 1,
            debug: None,
        }
    }

    fn validate_with_llvm_as(llvm: &str) {
        validate("llvm-as", &["-o", "/dev/null", "-"], llvm);
        validate("clang", &["-x", "ir", "-fsyntax-only", "-"], llvm);
    }

    fn validate(tool: &str, arguments: &[&str], llvm: &str) {
        let Ok(mut child) = Command::new(tool)
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        child
            .stdin
            .take()
            .unwrap()
            .write_all(llvm.as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{tool}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
