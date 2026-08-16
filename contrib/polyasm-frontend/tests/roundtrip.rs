use polyasm::{
    Opcode, SourceLanguage, UNUSED_REGISTER, ValueType, decode, encode, verify,
};
use polyasm_compiler::lower_module;
use polyasm_frontend::{CompileOptions, compile_c, compile_cpp, compile_rust};
use polyasm_runtime::{Interpreter, LinearMemory, UnsupportedHost, Value};

fn assert_roundtrip(module: polyasm::Module) -> polyasm::Module {
    verify(&module).unwrap();
    let bytes = encode(&module).unwrap();
    let decoded = decode(&bytes).unwrap();
    verify(&decoded).unwrap();
    assert_eq!(decoded, module);
    decoded
}

fn interpreter(
    module: &polyasm::Module,
) -> Interpreter<'_, UnsupportedHost, LinearMemory> {
    let memory = LinearMemory::new(module.memory_pages()).unwrap();
    Interpreter::with_parts(module, memory, UnsupportedHost).unwrap()
}

#[test]
fn c_compiles_verifies_and_roundtrips() {
    let source = "#include <stdint.h>\nint compare(int a, int b) { return (a == b) | ((a != b) << 1) | ((a < b) << 2) | ((a <= b) << 3) | ((a > b) << 4) | ((a >= b) << 5); }";
    let module = compile_c(source, CompileOptions::debug()).unwrap();
    let module = assert_roundtrip(module);
    assert_eq!(module.sources()[0].language(), SourceLanguage::C);
    assert_eq!(module.sources()[0].contents(), source.as_bytes());
}

#[test]
fn cpp_compiles_verifies_and_roundtrips_without_release_source() {
    let source = "constexpr unsigned long mix(unsigned long value) noexcept { return +(((((value << 2) | 3UL) ^ 1UL) & 255UL) >> 1); }";
    let module = compile_cpp(source, CompileOptions::release()).unwrap();
    let module = assert_roundtrip(module);
    assert!(module.sources().is_empty());
}

#[test]
fn rust_compiles_verifies_and_recovers_exact_source_bytes() {
    let source = "pub fn arithmetic(a: i64, b: i64) -> i64 {\r\n    // Exact source bytes are retained.\r\n    return -(((a + b * 2 - 3) / 4) % 5);\r\n}\r\n";
    let module = compile_rust(source, CompileOptions::debug()).unwrap();
    let module = assert_roundtrip(module);
    assert_eq!(module.sources()[0].language(), SourceLanguage::Rust);
    assert_eq!(module.sources()[0].contents(), source.as_bytes());
}

#[test]
fn rust_program_executes_calls_control_flow_locals_and_select() {
    let source = "pub fn run(a: i32) -> i32 {\n\
        let mut x: i32 = 0;\n\
        while x < 4 { x = x + 1; }\n\
        let chosen = if x == 4 { x } else { 0 };\n\
        return twice(chosen) + a;\n\
    }\n\
    fn twice(x: i32) -> i32 { x * 2 }";
    let module = assert_roundtrip(
        compile_rust(source, CompileOptions::debug()).unwrap(),
    );
    let graph = lower_module(&module).unwrap();
    assert_eq!(graph.functions.len(), 2);
    assert!(graph.functions[0].blocks.len() >= 4);
    assert!(!graph.debug.unwrap().mappings.is_empty());

    let mut runtime = interpreter(&module);
    let value = runtime.invoke_entry(&[Value::i32(3)]).unwrap().unwrap();
    assert_eq!(value.as_i32(0, 0).unwrap(), 11);
}

#[test]
fn c_include_program_executes_multiple_functions_and_branches() {
    let source = "#include <stdint.h>\n\
        int run(void) {\n\
            int x = 1;\n\
            while (x < 4) { x = x + 1; }\n\
            if (x == 4) { return twice(x); } else { return 0; }\n\
        }\n\
        int twice(int x) { return x * 2; }";
    let module =
        assert_roundtrip(compile_c(source, CompileOptions::debug()).unwrap());
    assert_eq!(module.sources()[0].contents(), source.as_bytes());
    let mut runtime = interpreter(&module);
    let value = runtime.invoke_entry(&[]).unwrap().unwrap();
    assert_eq!(value.as_i32(0, 0).unwrap(), 8);
}

#[test]
fn conventional_main_is_selected_after_a_helper_definition() {
    let source = "int twice(int x) { return x * 2; }\n\
                  int main(void) { return twice(4); }";
    let module = compile_c(source, CompileOptions::release()).unwrap();
    assert_eq!(module.entry(), 1);
    let mut runtime = interpreter(&module);
    let value = runtime.invoke_entry(&[]).unwrap().unwrap();
    assert_eq!(value.as_i32(1, 0).unwrap(), 8);
}

#[test]
fn cpp_decreasing_loop_and_noexcept_call_execute() {
    let source = "constexpr int decrement(int x) noexcept { return x - 1; }\n\
        int main(void) {\n\
            int x = 3;\n\
            while (x > 0) { x = x - 1; }\n\
            if (x == 0) { return decrement(8); } else { return 0; }\n\
        }";
    let module =
        assert_roundtrip(compile_cpp(source, CompileOptions::debug()).unwrap());
    assert_eq!(module.entry(), 1);
    assert_eq!(module.functions()[1].hints()[0].value, 3);
    let mut runtime = interpreter(&module);
    let value = runtime.invoke_entry(&[]).unwrap().unwrap();
    assert_eq!(value.as_i32(1, 0).unwrap(), 7);
}

#[test]
fn rust_float_and_void_call_abi_execute_and_lower() {
    let source = "pub fn run(value: f32) -> f32 {\n\
        ping();\n\
        let scaled: f32 = value * 1.5;\n\
        if scaled > 2.0 { return -scaled; } else { return scaled + 0.5; }\n\
    }\n\
    fn ping() {}";
    let module = assert_roundtrip(
        compile_rust(source, CompileOptions::debug()).unwrap(),
    );
    assert_eq!(module.sources()[0].contents(), source.as_bytes());
    assert_eq!(module.functions()[1].result(), None);
    let call = module.functions()[0]
        .code()
        .iter()
        .find(|instruction| instruction.opcode == Opcode::Call)
        .unwrap();
    assert_eq!(call.dst, UNUSED_REGISTER);
    assert_eq!(call.ty, ValueType::I32);
    let return_ = module.functions()[1].code().last().unwrap();
    assert_eq!(return_.opcode, Opcode::Return);
    assert_eq!(return_.src0, UNUSED_REGISTER);
    let graph = lower_module(&module).unwrap();
    assert!(graph.functions[1].signature.returns.is_empty());
    let mut runtime = interpreter(&module);
    let value = runtime.invoke_entry(&[Value::f32(2.0)]).unwrap().unwrap();
    assert_eq!(value.as_f32(0, 0).unwrap(), -3.0);
}

#[test]
fn c_double_and_explicit_void_return_execute_across_calls() {
    let source = "void consume(double value) { return; }\n\
        double add(double a, double b) { consume(a); return a + b; }\n\
        double main(void) { return add(1.25, 2.75); }";
    let module =
        assert_roundtrip(compile_c(source, CompileOptions::debug()).unwrap());
    assert_eq!(module.entry(), 2);
    assert_eq!(module.functions()[0].result(), None);
    let mut runtime = interpreter(&module);
    let value = runtime.invoke_entry(&[]).unwrap().unwrap();
    assert_eq!(value.as_f64(2, 0).unwrap(), 4.0);
}

#[test]
fn cpp_float_and_implicit_void_return_execute() {
    let source = "void ping(void) noexcept {}\n\
        float main(void) { ping(); return -1.25F * 2.0F; }";
    let module = assert_roundtrip(
        compile_cpp(source, CompileOptions::release()).unwrap(),
    );
    assert!(module.sources().is_empty());
    let mut runtime = interpreter(&module);
    let value = runtime.invoke_entry(&[]).unwrap().unwrap();
    assert_eq!(value.as_f32(1, 0).unwrap(), -2.5);
}

#[test]
fn invalid_float_and_void_uses_fail_closed() {
    for source in [
        "fn bad() -> f32 { 1 }",
        "fn value() -> i32 { 1 } fn bad() { value() }",
        "fn sink() {} fn bad() -> i32 { sink() }",
        "fn bad(value: f32) -> f32 { !value }",
        "fn bad() -> f32 { let mut x: f32 = 0.0; while x < 2.0 { x = x + 1.0; } x }",
    ] {
        assert!(compile_rust(source, CompileOptions::release()).is_err());
    }
    assert!(
        compile_c(
            "float bad(float x) { return x % 1.0F; }",
            CompileOptions::release(),
        )
        .is_err()
    );
}
