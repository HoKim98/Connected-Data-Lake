use alloc::{format, string::String, string::ToString, vec::Vec};

use polyasm::{Function, Module, ValueType};
use polyasm_compiler::BuiltinCost;
use polyasm_runtime::HybridExecutor;
#[cfg(not(all(feature = "pinned-memory", unix)))]
use polyasm_runtime::LinearMemory;
#[cfg(all(feature = "pinned-memory", unix))]
use polyasm_runtime::PinnedMemory;
use polyasm_runtime::{
    Interpreter, Limits, LoopbackHost, PAGE_SIZE, Value, WasmArtifact,
};

use crate::{
    args::Engine,
    error::{Error, Result},
};

pub fn run(
    module: &Module,
    args: &[String],
    cost: BuiltinCost,
    engine: Engine,
) -> Result<String> {
    let function = module
        .functions()
        .get(module.entry() as usize)
        .ok_or_else(|| Error::message("entry function is missing"))?;
    let values = parse_values(function, args)?;
    if engine == Engine::Ebpf {
        let mut executor = HybridExecutor::new_user_ebpf_with_cost(
            module,
            memory(module)?,
            host()?,
            &cost,
        )?;
        let results = executor.invoke_entry(&values)?;
        return execution_text(executor.host_mut().output(), &results);
    }
    if engine == Engine::Wasm {
        let artifact = WasmArtifact::compile(module)?;
        let mut memory = memory(module)?;
        let mut host = host()?;
        let results = artifact.invoke_entry_with_host(
            &values,
            &mut memory,
            &mut host,
            Limits::default(),
        )?;
        return execution_text(host.output(), &results);
    }
    #[cfg(feature = "jit")]
    {
        if engine == Engine::Auto {
            let mut executor = HybridExecutor::new_native_with_host_and_cost(
                module,
                host()?,
                &cost,
            )?;
            let results = executor.invoke_entry(&values)?;
            return execution_text(executor.host_mut().output(), &results);
        }
    }
    let mut executor =
        Interpreter::with_parts(module, memory(module)?, host()?)?;
    let result = executor.invoke_entry(&values)?;
    let values = result.as_slice();
    execution_text(executor.host_mut().output(), values)
}

fn execution_text(output: &[u8], values: &[Value]) -> Result<String> {
    let output = core::str::from_utf8(output)
        .map_err(|_| Error::message("ePipe output is not UTF-8"))?;
    let mut text = String::from(output);
    text.push_str(&values_text(values)?);
    Ok(text)
}

fn host() -> Result<LoopbackHost> {
    LoopbackHost::new(1, 1, PAGE_SIZE)
        .ok_or_else(|| Error::message("eDMA endpoint allocation failed"))
}

#[cfg(not(all(feature = "pinned-memory", unix)))]
fn memory(module: &Module) -> Result<LinearMemory> {
    LinearMemory::new(module.memory_pages())
        .ok_or_else(|| Error::message("guest memory allocation failed"))
}

#[cfg(all(feature = "pinned-memory", unix))]
fn memory(module: &Module) -> Result<PinnedMemory> {
    PinnedMemory::new(module.memory_pages())
        .map_err(|error| Error::message(error.to_string()))
}

fn values_text(values: &[Value]) -> Result<String> {
    match values {
        [] => Ok(String::new()),
        [value] => value_text(*value),
        _ => Err(Error::message("entry returned multiple values")),
    }
}

macro_rules! parse_scalar {
    ($text:expr, $ty:expr; $(
        $variant:ident => $primitive:ty => $constructor:ident
    ),+ $(,)?) => {
        match $ty {
            $(ValueType::$variant => $text
                .parse::<$primitive>()
                .map(Value::$constructor)
                .map_err(|_| Error::message(format!(
                    "invalid {} argument: {}",
                    stringify!($primitive),
                    $text,
                )))?,)+
        }
    };
}

fn parse_values(function: &Function, args: &[String]) -> Result<Vec<Value>> {
    if function.params().len() != args.len() {
        return Err(Error::message(format!(
            "entry expects {} arguments, received {}",
            function.params().len(),
            args.len()
        )));
    }
    function
        .params()
        .iter()
        .zip(args)
        .map(|(&ty, text)| {
            Ok(parse_scalar!(text, ty;
                F32 => f32 => f32,
                F64 => f64 => f64,
                I32 => i32 => i32,
                I64 => i64 => i64,
                U32 => u32 => u32,
                U64 => u64 => u64,
            ))
        })
        .collect()
}

macro_rules! display_scalar {
    ($value:expr; $(
        $variant:ident => $accessor:ident
    ),+ $(,)?) => {
        match $value.ty() {
            $(ValueType::$variant => $value
                .$accessor(u32::MAX, u32::MAX)?
                .to_string(),)+
        }
    };
}

fn value_text(value: Value) -> Result<String> {
    let value = display_scalar!(value;
        F32 => as_f32,
        F64 => as_f64,
        I32 => as_i32,
        I64 => as_i64,
        U32 => as_u32,
        U64 => as_u64,
    );
    Ok(format!("{value}\n"))
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicBool, Ordering};

    use crate::{args::Language, example, source};

    use super::*;

    static MEMORY_TEST_LOCK: AtomicBool = AtomicBool::new(false);

    struct MemoryTestGuard;

    fn lock_memory() -> MemoryTestGuard {
        while MEMORY_TEST_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        MemoryTestGuard
    }

    impl Drop for MemoryTestGuard {
        fn drop(&mut self) {
            MEMORY_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    fn module(source: &str) -> Module {
        polyasm::decode(&source::compile(source, Language::Rust, true).unwrap())
            .unwrap()
    }

    #[test]
    fn runs_auto_interpreter_and_internal_wasm() {
        let _memory = lock_memory();
        let module =
            module("pub fn add(lhs: i64, rhs: i64) -> i64 { lhs + rhs }");
        let args = ["19".into(), "23".into()];
        assert_eq!(
            run(&module, &args, BuiltinCost::SteadyState, Engine::Auto)
                .unwrap(),
            "42\n"
        );
        assert_eq!(
            run(&module, &args, BuiltinCost::default(), Engine::Interpreter,)
                .unwrap(),
            "42\n"
        );
        assert_eq!(
            run(&module, &args, BuiltinCost::default(), Engine::Wasm).unwrap(),
            "42\n"
        );
    }

    #[test]
    fn parses_unsigned_and_float_arguments_by_signature() {
        let unsigned = module("pub fn id(value: u32) -> u32 { value }");
        assert_eq!(
            parse_values(&unsigned.functions()[0], &["42".into()]).unwrap(),
            [Value::u32(42)]
        );

        let float = Value::f64(1.5);
        assert_eq!(value_text(float).unwrap(), "1.5\n");
    }

    #[test]
    fn transfers_hello_through_edma_and_epipe_on_every_portable_engine() {
        let _memory = lock_memory();
        let module = example::hello();
        for engine in [Engine::Ebpf, Engine::Interpreter, Engine::Wasm] {
            assert_eq!(
                run(&module, &[], BuiltinCost::default(), engine).unwrap(),
                core::str::from_utf8(example::HELLO_MESSAGE).unwrap(),
            );
        }
    }

    #[cfg(all(feature = "pinned-memory", unix))]
    #[test]
    fn hosted_cli_default_is_fixed_and_pinned() {
        use polyasm_runtime::{
            FixedMemory, LINEAR_MEMORY_BASE, MemoryLayout, PinnedMemory,
        };

        let _memory = lock_memory();
        let module = module("pub fn answer() -> i64 { 42 }");
        let mut memory = memory(&module).unwrap();
        let _: &PinnedMemory = &memory;
        let layout =
            MemoryLayout::capture(&mut memory, module.memory_pages()).unwrap();

        assert_eq!(layout.address(), LINEAR_MEMORY_BASE);
        assert_eq!(layout.bytes(), memory.as_slice().len());
        assert!(layout.is_pinned());
        assert!(layout.matches(&mut memory));
    }
}
