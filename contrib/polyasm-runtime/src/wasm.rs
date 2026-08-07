extern crate alloc;

use alloc::vec::Vec;

use polyasm::ValueType;
use polyasm_compiler::{emit::WasmEmitter, graph, lower_module};

use crate::{
    error::{Error, ErrorKind, Result},
    limits::Limits,
    memory::GuestMemory,
    syscall::{Host, UnsupportedHost},
    value::Value,
};

mod decode;
mod execute;
mod model;

/// A validated import-free Wasm fallback compiled from PolyASM.
#[derive(Clone, Debug)]
pub struct WasmArtifact {
    bytes: Vec<u8>,
    entry: u32,
    module: model::Module,
    signatures: Vec<Signature>,
}

#[derive(Clone, Debug)]
struct Signature {
    params: Vec<ValueType>,
    returns: Vec<ValueType>,
}

impl WasmArtifact {
    /// Lowers a `.poly` module and retains its validated Wasm byte stream.
    pub fn compile(source: &polyasm::Module) -> Result<Self> {
        polyasm::verify(source).map_err(|_| invalid_module())?;
        let graph = lower_module(source).map_err(|_| invalid_module())?;
        let entry = graph.entry.ok_or_else(invalid_module)?;
        Self::compile_graph(&graph, entry)
    }

    pub(crate) fn compile_graph(
        source: &graph::Module,
        entry: u32,
    ) -> Result<Self> {
        let mut source = source.clone();
        source.entry = Some(entry);
        let bytes =
            WasmEmitter.emit(&source).map_err(|_| unsupported(entry))?;
        let module = decode::decode(&bytes)?;
        if module.entry != entry || module.memory_pages != source.memory_pages {
            return Err(invalid_wasm());
        }
        let signatures = source
            .functions
            .iter()
            .map(|function| Signature {
                params: function
                    .signature
                    .params
                    .iter()
                    .copied()
                    .map(value_type)
                    .collect(),
                returns: function
                    .signature
                    .returns
                    .iter()
                    .copied()
                    .map(value_type)
                    .collect(),
            })
            .collect::<Vec<_>>();
        validate_signatures(&module, &signatures)?;
        Ok(Self {
            bytes,
            entry,
            module,
            signatures,
        })
    }

    /// Returns the exact Wasm artifact consumed by the internal engine.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the callable entry function index.
    #[inline]
    pub const fn entry(&self) -> u32 {
        self.entry
    }

    /// Invokes the internal entry through the export-free Wasm engine.
    pub fn invoke_entry(
        &self,
        args: &[Value],
        memory: &mut impl GuestMemory,
        limits: Limits,
    ) -> Result<Vec<Value>> {
        let mut host = UnsupportedHost;
        self.invoke_entry_with_host(args, memory, &mut host, limits)
    }

    /// Invokes the internal entry with the canonical eDMA/ePipe Host ABI.
    pub fn invoke_entry_with_host<H: Host + ?Sized>(
        &self,
        args: &[Value],
        memory: &mut impl GuestMemory,
        host: &mut H,
        limits: Limits,
    ) -> Result<Vec<Value>> {
        let mut fuel = limits.fuel;
        self.invoke_with_fuel(self.entry, args, memory, host, limits, &mut fuel)
    }

    /// Invokes a compiled function through the internal Wasm engine.
    pub fn invoke(
        &self,
        function: u32,
        args: &[Value],
        memory: &mut impl GuestMemory,
        limits: Limits,
    ) -> Result<Vec<Value>> {
        let mut host = UnsupportedHost;
        self.invoke_with_host(function, args, memory, &mut host, limits)
    }

    /// Invokes a compiled function with the canonical eDMA/ePipe Host ABI.
    pub fn invoke_with_host<H: Host + ?Sized>(
        &self,
        function: u32,
        args: &[Value],
        memory: &mut impl GuestMemory,
        host: &mut H,
        limits: Limits,
    ) -> Result<Vec<Value>> {
        let mut fuel = limits.fuel;
        self.invoke_with_fuel(function, args, memory, host, limits, &mut fuel)
    }

    pub(crate) fn invoke_with_fuel<H: Host + ?Sized>(
        &self,
        function: u32,
        args: &[Value],
        memory: &mut impl GuestMemory,
        host: &mut H,
        limits: Limits,
        fuel: &mut u64,
    ) -> Result<Vec<Value>> {
        let signature = self
            .signatures
            .get(function as usize)
            .ok_or_else(invalid_wasm)?;
        if args.len() != signature.params.len()
            || args
                .iter()
                .zip(&signature.params)
                .any(|(value, ty)| value.ty() != *ty)
        {
            return Err(Error::new(ErrorKind::InvalidArgument, function, 0));
        }
        let args = args.iter().copied().map(scalar).collect::<Vec<_>>();
        let results = execute::invoke(
            &self.module,
            function,
            &args,
            memory,
            host,
            limits,
            fuel,
        )?;
        if results.len() != signature.returns.len() {
            return Err(invalid_wasm());
        }
        results
            .into_iter()
            .zip(&signature.returns)
            .map(|(value, &ty)| restore(value, ty, function))
            .collect()
    }
}

fn validate_signatures(
    module: &model::Module,
    signatures: &[Signature],
) -> Result<()> {
    if module.functions.len() != signatures.len() {
        return Err(invalid_wasm());
    }
    for (index, (function, expected)) in
        module.functions.iter().zip(signatures).enumerate()
    {
        let actual = module
            .signatures
            .get(function.signature as usize)
            .ok_or_else(invalid_wasm)?;
        let params = expected.params.iter().copied().map(wasm_type);
        let returns = expected.returns.iter().copied().map(wasm_type);
        if !actual.params.iter().copied().eq(params)
            || !actual.returns.iter().copied().eq(returns)
        {
            return Err(Error::new(ErrorKind::InvalidWasm, index as u32, 0));
        }
    }
    Ok(())
}

fn restore(
    value: model::Scalar,
    ty: ValueType,
    function: u32,
) -> Result<Value> {
    let bits = match (wasm_type(ty), value) {
        (model::ValueType::I32, model::Scalar::I32(value))
        | (model::ValueType::F32, model::Scalar::F32(value)) => value as u64,
        (model::ValueType::I64, model::Scalar::I64(value))
        | (model::ValueType::F64, model::Scalar::F64(value)) => value,
        _ => return Err(Error::new(ErrorKind::InvalidWasm, function, 0)),
    };
    Ok(Value::from_bits(ty, bits))
}

const fn scalar(value: Value) -> model::Scalar {
    match value.ty() {
        ValueType::I32 | ValueType::U32 => {
            model::Scalar::I32(value.bits() as u32)
        }
        ValueType::I64 | ValueType::U64 => model::Scalar::I64(value.bits()),
        ValueType::F32 => model::Scalar::F32(value.bits() as u32),
        ValueType::F64 => model::Scalar::F64(value.bits()),
    }
}

pub(crate) const fn value_type(ty: graph::ValueType) -> ValueType {
    match ty {
        graph::ValueType::I32 => ValueType::I32,
        graph::ValueType::I64 => ValueType::I64,
        graph::ValueType::U32 => ValueType::U32,
        graph::ValueType::U64 => ValueType::U64,
        graph::ValueType::F32 => ValueType::F32,
        graph::ValueType::F64 => ValueType::F64,
    }
}

const fn wasm_type(ty: ValueType) -> model::ValueType {
    match ty {
        ValueType::I32 | ValueType::U32 => model::ValueType::I32,
        ValueType::I64 | ValueType::U64 => model::ValueType::I64,
        ValueType::F32 => model::ValueType::F32,
        ValueType::F64 => model::ValueType::F64,
    }
}

const fn invalid_module() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}

const fn invalid_wasm() -> Error {
    Error::new(ErrorKind::InvalidWasm, u32::MAX, u32::MAX)
}

const fn unsupported(function: u32) -> Error {
    Error::new(ErrorKind::UnsupportedInstruction, function, 0)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use polyasm::{
        Function, Instruction, Module, Opcode, UNUSED_REGISTER, ValueType,
    };
    use polyasm_compiler::graph::{
        AtomicOperator, BasicBlock as GraphBlock, Function as GraphFunction,
        Instruction as GraphInstruction, MemoryAddress, MemoryWidth,
        Module as GraphModule, Signature as GraphSignature,
        Terminator as GraphTerminator, ValueType as GraphValueType,
    };

    use super::WasmArtifact;
    use crate::{
        GuestMemory, Interpreter, Limits, LinearMemory, UnsupportedHost, Value,
    };

    #[test]
    fn executes_integer_branch_call_and_memory_from_wasm_bytes() {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "add",
            vec![ValueType::I32, ValueType::I32],
            Some(ValueType::I32),
            vec![ValueType::I32, ValueType::I32, ValueType::I32],
            vec![
                Instruction::binary(Opcode::Add, ValueType::I32, 2, 0, 1),
                Instruction::return_(ValueType::I32, 2),
            ],
        ));
        let entry = module.push_function(Function::new(
            "entry",
            vec![ValueType::I32],
            Some(ValueType::I32),
            vec![
                ValueType::I32,
                ValueType::I32,
                ValueType::I32,
                ValueType::I32,
                ValueType::I32,
                ValueType::I32,
            ],
            vec![
                Instruction::constant(ValueType::I32, 1, 8),
                Instruction::constant(ValueType::I32, 2, 20),
                Instruction::constant(ValueType::I32, 3, 22),
                Instruction::call(ValueType::I32, 4, 2, 2, 0),
                Instruction::store(ValueType::I32, 1, 4, 0),
                Instruction::load(ValueType::I32, 5, 1, 0),
                Instruction::branch_if(0, 8),
                Instruction::return_(ValueType::I32, 2),
                Instruction::return_(ValueType::I32, 5),
            ],
        ));
        module.set_entry(entry);

        let artifact = WasmArtifact::compile(&module).unwrap();
        assert_eq!(&artifact.bytes()[..8], b"\0asm\x01\0\0\0");
        let mut memory = LinearMemory::new(1).unwrap();
        assert_eq!(
            artifact.invoke_entry(
                &[Value::i32(1)],
                &mut memory,
                Limits::default()
            ),
            Ok(vec![Value::i32(42)])
        );
        assert_eq!(&memory.as_slice()[8..12], &42_i32.to_le_bytes());
        assert_eq!(
            artifact.invoke_entry(
                &[Value::i32(0)],
                &mut memory,
                Limits::default()
            ),
            Ok(vec![Value::i32(20)])
        );
    }

    #[test]
    fn executes_wide_memory_size_results() {
        for (ty, expected) in [
            (ValueType::I64, Value::i64(2)),
            (ValueType::U64, Value::u64(2)),
        ] {
            let mut module = Module::new(2);
            module.push_function(Function::new(
                "wide_memory_size",
                vec![],
                Some(ty),
                vec![ty],
                vec![
                    Instruction::new(
                        Opcode::MemorySize,
                        ty,
                        0,
                        UNUSED_REGISTER,
                        UNUSED_REGISTER,
                        0,
                    ),
                    Instruction::return_(ty, 0),
                ],
            ));
            let artifact = WasmArtifact::compile(&module).unwrap();
            assert_eq!(
                artifact.invoke_entry(
                    &[],
                    &mut LinearMemory::new(2).unwrap(),
                    Limits::default(),
                ),
                Ok(vec![expected])
            );
        }
    }

    #[test]
    fn rejects_memory_that_does_not_match_the_fixed_wasm_pages() {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "fixed",
            vec![],
            None,
            vec![],
            vec![Instruction::return_void()],
        ));
        let artifact = WasmArtifact::compile(&module).unwrap();
        let error = artifact
            .invoke_entry(
                &[],
                &mut LinearMemory::new(2).unwrap(),
                Limits::default(),
            )
            .unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::InvalidArgument);
    }

    #[test]
    fn guarded_addresses_match_polyasm_without_u32_wrapping() {
        for (base, offset) in [(u32::MAX, 1), (0, -1)] {
            let module = load_module(offset);
            let mut interpreter = Interpreter::with_parts(
                &module,
                LinearMemory::new(1).unwrap(),
                UnsupportedHost,
            )
            .unwrap();
            let interpreter = interpreter.invoke_entry(&[Value::u32(base)]);
            let artifact = WasmArtifact::compile(&module).unwrap();
            let wasm = artifact.invoke_entry(
                &[Value::u32(base)],
                &mut LinearMemory::new(1).unwrap(),
                Limits::default(),
            );
            assert!(
                interpreter.is_err(),
                "PolyASM must reject {base}+{offset}"
            );
            assert!(wasm.is_err(), "Wasm must reject {base}+{offset}");
        }
        let module = load_module_with_address(1, ValueType::U64);
        let mut interpreter = Interpreter::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();
        let interpreter = interpreter.invoke_entry(&[Value::u64(u64::MAX)]);
        let artifact = WasmArtifact::compile(&module).unwrap();
        let wasm = artifact.invoke_entry(
            &[Value::u64(u64::MAX)],
            &mut LinearMemory::new(1).unwrap(),
            Limits::default(),
        );
        assert!(interpreter.is_err());
        assert!(wasm.is_err());

        let module = load_module(0);
        let mut interpreter_memory = LinearMemory::new(1).unwrap();
        interpreter_memory.as_mut_slice()[32..36]
            .copy_from_slice(&42_u32.to_le_bytes());
        let mut interpreter = Interpreter::with_parts(
            &module,
            interpreter_memory,
            UnsupportedHost,
        )
        .unwrap();
        let interpreter = interpreter
            .invoke_entry(&[Value::u32(32)])
            .unwrap()
            .unwrap();
        let artifact = WasmArtifact::compile(&module).unwrap();
        let mut wasm_memory = LinearMemory::new(1).unwrap();
        wasm_memory.as_mut_slice()[32..36]
            .copy_from_slice(&42_u32.to_le_bytes());
        let wasm = artifact
            .invoke_entry(
                &[Value::u32(32)],
                &mut wasm_memory,
                Limits::default(),
            )
            .unwrap();
        assert_eq!(wasm, [interpreter]);
    }

    #[test]
    fn atomics_match_the_interpreter_for_width_result_and_alignment() {
        for (opcode, ty, address, initial, value, next) in [
            (Opcode::AtomicAdd, ValueType::U32, 8, 7_u64, 5_u64, 12_u64),
            (Opcode::AtomicXor, ValueType::U64, 16, 11_u64, 3_u64, 8_u64),
        ] {
            let module = atomic_module(opcode, ty);
            let width = ty.bytes();
            let mut interpreter_memory = LinearMemory::new(1).unwrap();
            interpreter_memory.as_mut_slice()
                [address as usize..address as usize + width]
                .copy_from_slice(&initial.to_le_bytes()[..width]);
            let mut interpreter = Interpreter::with_parts(
                &module,
                interpreter_memory,
                UnsupportedHost,
            )
            .unwrap();
            let args =
                [Value::from_bits(ty, address), Value::from_bits(ty, value)];
            let interpreter_result =
                interpreter.invoke_entry(&args).unwrap().unwrap();

            let artifact = WasmArtifact::compile(&module).unwrap();
            let mut wasm_memory = LinearMemory::new(1).unwrap();
            wasm_memory.as_mut_slice()
                [address as usize..address as usize + width]
                .copy_from_slice(&initial.to_le_bytes()[..width]);
            let wasm_result = artifact
                .invoke_entry(&args, &mut wasm_memory, Limits::default())
                .unwrap();

            assert_eq!(interpreter_result.bits(), initial);
            assert_eq!(wasm_result, [interpreter_result]);
            assert_eq!(
                &wasm_memory.as_slice()
                    [address as usize..address as usize + width],
                &next.to_le_bytes()[..width]
            );
            assert_eq!(wasm_memory.as_slice(), interpreter.memory().as_slice());
        }

        let module = atomic_module(Opcode::AtomicAdd, ValueType::U32);
        let args = [Value::u32(2), Value::u32(1)];
        let mut interpreter = Interpreter::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();
        let interpreter_error = interpreter.invoke_entry(&args).unwrap_err();
        let artifact = WasmArtifact::compile(&module).unwrap();
        let wasm_error = artifact
            .invoke_entry(
                &args,
                &mut LinearMemory::new(1).unwrap(),
                Limits::default(),
            )
            .unwrap_err();
        assert_eq!(
            interpreter_error.kind(),
            crate::ErrorKind::MemoryOutOfBounds
        );
        assert_eq!(wasm_error.kind(), interpreter_error.kind());
    }

    #[test]
    fn executes_atomic_compare_exchange_markers() {
        let mut function = GraphFunction::new(
            "compare_exchange",
            GraphSignature {
                params: vec![
                    GraphValueType::U64,
                    GraphValueType::U64,
                    GraphValueType::U64,
                ],
                returns: vec![GraphValueType::U64],
            },
        );
        function.registers.push(GraphValueType::U64);
        function.blocks.push(GraphBlock::new(
            vec![GraphInstruction::Atomic {
                operator: AtomicOperator::CompareExchange,
                width: MemoryWidth::U64,
                dst: 3,
                address: MemoryAddress::Register {
                    base: 0,
                    offset: 0,
                    upper_bound: None,
                },
                src: 1,
                expected: Some(2),
            }],
            GraphTerminator::Return(vec![3]),
        ));
        let module = GraphModule {
            functions: vec![function],
            entry: Some(0),
            memory_pages: 1,
            debug: None,
        };
        let artifact = WasmArtifact::compile_graph(&module, 0).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        memory.as_mut_slice()[24..32].copy_from_slice(&11_u64.to_le_bytes());

        assert_eq!(
            artifact.invoke_entry(
                &[Value::u64(24), Value::u64(17), Value::u64(11)],
                &mut memory,
                Limits::default(),
            ),
            Ok(vec![Value::u64(11)])
        );
        assert_eq!(&memory.as_slice()[24..32], &17_u64.to_le_bytes());
        assert_eq!(
            artifact.invoke_entry(
                &[Value::u64(24), Value::u64(19), Value::u64(11)],
                &mut memory,
                Limits::default(),
            ),
            Ok(vec![Value::u64(17)])
        );
        assert_eq!(&memory.as_slice()[24..32], &17_u64.to_le_bytes());
    }

    #[test]
    fn wide_select_and_branch_conditions_preserve_high_bits() {
        for (ty, nonzero) in [
            (ValueType::U64, Value::u64(1_u64 << 40)),
            (ValueType::I64, Value::i64(i64::MIN)),
        ] {
            let module = wide_condition_module(ty);
            let mut interpreter = Interpreter::with_parts(
                &module,
                LinearMemory::new(1).unwrap(),
                UnsupportedHost,
            )
            .unwrap();
            let artifact = WasmArtifact::compile(&module).unwrap();
            let mut memory = LinearMemory::new(1).unwrap();
            for (condition, expected) in
                [(Value::zero(ty), Value::i64(20)), (nonzero, Value::i64(42))]
            {
                let interpreter =
                    interpreter.invoke_entry(&[condition]).unwrap().unwrap();
                let wasm = artifact
                    .invoke_entry(&[condition], &mut memory, Limits::default())
                    .unwrap();
                assert_eq!(interpreter, expected);
                assert_eq!(wasm, [interpreter]);
            }
        }
    }

    #[test]
    fn fuel_stops_a_wasm_loop() {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "loop",
            vec![],
            None,
            vec![],
            vec![Instruction::branch(0)],
        ));
        let artifact = WasmArtifact::compile(&module).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        let error = artifact
            .invoke_entry(
                &[],
                &mut memory,
                Limits {
                    call_depth: 8,
                    fuel: 16,
                },
            )
            .unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::FuelExhausted);
    }

    fn load_module(offset: i64) -> Module {
        load_module_with_address(offset, ValueType::U32)
    }

    fn load_module_with_address(offset: i64, address: ValueType) -> Module {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "load",
            vec![address],
            Some(ValueType::U32),
            vec![address, ValueType::U32],
            vec![
                Instruction::load(ValueType::U32, 1, 0, offset),
                Instruction::return_(ValueType::U32, 1),
            ],
        ));
        module
    }

    fn atomic_module(opcode: Opcode, ty: ValueType) -> Module {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "atomic",
            vec![ty, ty],
            Some(ty),
            vec![ty, ty, ty],
            vec![
                Instruction::new(opcode, ty, 2, 0, 1, 0),
                Instruction::return_(ty, 2),
            ],
        ));
        module
    }

    fn wide_condition_module(condition: ValueType) -> Module {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "wide_condition",
            vec![condition],
            Some(ValueType::I64),
            vec![condition, ValueType::I64, ValueType::I64, ValueType::I64],
            vec![
                Instruction::constant(ValueType::I64, 1, 20),
                Instruction::constant(ValueType::I64, 2, 42),
                Instruction::new(Opcode::Select, ValueType::I64, 3, 0, 2, 1),
                Instruction::branch_if(0, 5),
                Instruction::return_(ValueType::I64, 3),
                Instruction::return_(ValueType::I64, 3),
            ],
        ));
        module
    }
}
