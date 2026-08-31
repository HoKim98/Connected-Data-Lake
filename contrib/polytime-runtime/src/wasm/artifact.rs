use alloc::vec::Vec;

use polyasm::ValueType;
use polytime_compiler::{emit::WasmEmitter, graph, lower_module};

use crate::{
    error::{Error, ErrorKind, Result},
    limits::Limits,
    memory::GuestMemory,
    syscall::{Host, UnsupportedHost},
    value::Value,
};

use crate::wasm::{
    decode, execute, model,
    protection::{
        WasmExecutionProfile, WasmExecutionState, WasmMemoryProtection,
        WasmProtectionPlan,
    },
    static_memory::{derive_static_memory, invalid_wasm, protection_plan},
};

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
    pub fn compile(source: &::polyasm::Module) -> Result<Self> {
        Self::compile_with_memory_protection(
            source,
            WasmMemoryProtection::Automatic,
        )
    }

    /// Compiles with automatic proof use or explicitly retained guards.
    pub fn compile_with_memory_protection(
        source: &::polyasm::Module,
        protection: WasmMemoryProtection,
    ) -> Result<Self> {
        #[cfg(feature = "guard-verify")]
        ::polyasm::verify(source).map_err(|_| invalid_module())?;
        let graph = lower_module(source).map_err(|_| invalid_module())?;
        let entry = graph.entry.ok_or_else(invalid_module)?;
        Self::compile_graph_with_memory_protection(&graph, entry, protection)
    }

    pub(crate) fn compile_graph(
        source: &graph::Module,
        entry: u32,
    ) -> Result<Self> {
        Self::compile_graph_with_memory_protection(
            source,
            entry,
            WasmMemoryProtection::Automatic,
        )
    }

    fn compile_graph_with_memory_protection(
        source: &graph::Module,
        entry: u32,
        protection: WasmMemoryProtection,
    ) -> Result<Self> {
        let mut requested = source.clone();
        requested.entry = Some(entry);
        let emission = WasmEmitter
            .emit_with_graph(&requested)
            .map_err(|_| unsupported(entry))?;
        let (bytes, source) = emission.into_parts();
        let mut module = decode::decode(&bytes)?;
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
        if protection == WasmMemoryProtection::Automatic {
            derive_static_memory(&source, &mut module)?;
        }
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

    /// Invokes the entry and returns observed protection work.
    pub fn invoke_entry_profiled(
        &self,
        args: &[Value],
        memory: &mut impl GuestMemory,
        limits: Limits,
    ) -> Result<(Vec<Value>, WasmExecutionProfile)> {
        let mut host = UnsupportedHost;
        let mut fuel = limits.fuel;
        let mut profile = WasmExecutionProfile::default();
        let state = WasmExecutionState::new(&mut fuel, &mut profile);
        let output = self.invoke_with_fuel_profiled(
            self.entry, args, memory, &mut host, limits, state,
        )?;
        Ok((output, profile))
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

    pub(crate) fn invoke_with_fuel<H: Host + ?Sized>(
        &self,
        function: u32,
        args: &[Value],
        memory: &mut impl GuestMemory,
        host: &mut H,
        limits: Limits,
        fuel: &mut u64,
    ) -> Result<Vec<Value>> {
        let mut profile = WasmExecutionProfile::default();
        let state = WasmExecutionState::new(fuel, &mut profile);
        self.invoke_with_fuel_profiled(
            function, args, memory, host, limits, state,
        )
    }

    fn invoke_with_fuel_profiled<H: Host + ?Sized>(
        &self,
        function: u32,
        args: &[Value],
        memory: &mut impl GuestMemory,
        host: &mut H,
        limits: Limits,
        state: WasmExecutionState<'_>,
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
            state,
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

    /// Returns the concrete bounds-check paths in the runtime plan.
    #[inline]
    pub fn protection_plan(&self) -> WasmProtectionPlan {
        protection_plan(&self.module)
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

#[inline]
const fn invalid_module() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}

#[inline]
const fn unsupported(function: u32) -> Error {
    Error::new(ErrorKind::UnsupportedInstruction, function, 0)
}
