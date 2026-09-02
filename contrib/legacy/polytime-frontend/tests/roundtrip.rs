use polyasm::{
    Opcode, SourceLanguage, UNUSED_REGISTER, ValueType, decode, encode, verify,
};
use polytime_compiler::{
    capability::{AnalysisHints, Capability, FunctionAnalyzer},
    lower_module,
};
use polytime_frontend::{
    CompileOptions, compile_c, compile_c_with_includes, compile_cpp,
    compile_cpp_with_includes, compile_rust,
};
use polytime_runtime::{Interpreter, LinearMemory, UnsupportedHost, Value};

fn assert_roundtrip(module: ::polyasm::Module) -> ::polyasm::Module {
    verify(&module).unwrap();
    let bytes = encode(&module).unwrap();
    let decoded = decode(&bytes).unwrap();
    verify(&decoded).unwrap();
    assert_eq!(decoded, module);
    decoded
}

fn interpreter(
    module: &::polyasm::Module,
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

/// LANG rule 18's literal source must reach a real target, not a fold.
#[test]
fn rust_raw_pointer_source_stores_loads_and_executes() {
    let source = "fn main() -> i32 {\n\
        \x20   let a = 42;\n\
        \x20   let b = &a as *const i32;\n\
        \x20   let c = unsafe { *b };\n\
        \x20   c\n\
    }\n";
    let module = assert_roundtrip(
        compile_rust(source, CompileOptions::debug()).unwrap(),
    );
    assert_eq!(module.sources()[0].contents(), source.as_bytes());

    // The address is a real fixed guest address, never zero, and the taken
    // place is reached by an actual typed store and load of the pointee.
    let code = module.functions()[0].code();
    let store = code
        .iter()
        .find(|instruction| instruction.opcode == Opcode::StoreLittle)
        .unwrap();
    let load = code
        .iter()
        .find(|instruction| instruction.opcode == Opcode::LoadLittle)
        .unwrap();
    assert_eq!(store.ty, ValueType::I32);
    assert_eq!(load.ty, ValueType::I32);
    assert_eq!(store.immediate, 0);
    assert_eq!(load.immediate, 0);
    let address = code
        .iter()
        .find(|instruction| {
            instruction.opcode == Opcode::Const
                && instruction.ty == ValueType::U32
        })
        .unwrap();
    assert!(address.immediate > 0);
    assert_eq!(address.dst, store.src0);

    let mut runtime = interpreter(&module);
    let value = runtime.invoke_entry(&[]).unwrap().unwrap();
    assert_eq!(value.as_i32(0, 0).unwrap(), 42);

    // Rule 3's `Always<EBPF>` is what admits the transcompilation, and the
    // slot is fixed guest memory rather than the kernel verifier's 512-byte
    // frame, so `LinuxSafe` stays unproven instead of being assumed.
    let graph = lower_module(&module).unwrap();
    let report = FunctionAnalyzer
        .analyze_with_memory(
            &graph.functions[0],
            AnalysisHints::default(),
            graph.memory_pages,
        )
        .unwrap();
    assert!(report.proves(Capability::Ebpf));
    assert!(report.proves(Capability::StaticMemory));
    assert!(report.proves(Capability::StaticMemoryUpper));
    assert!(!report.proves(Capability::LinuxSafe));

    // A write to the addressed place is observed through the pointer, so the
    // slot is authoritative storage rather than a compile-time alias.
    let module = compile_rust(
        "fn main() -> i32 {\n\
            \x20   let mut a = 42;\n\
            \x20   let b = &mut a as *mut i32;\n\
            \x20   a = 7;\n\
            \x20   unsafe { *b }\n\
        }\n",
        CompileOptions::release(),
    )
    .unwrap();
    let mut runtime = interpreter(&module);
    let value = runtime.invoke_entry(&[]).unwrap().unwrap();
    assert_eq!(value.as_i32(0, 0).unwrap(), 7);
}

#[test]
fn invalid_raw_pointer_uses_fail_closed() {
    for source in [
        // A dereference outside `unsafe`, exactly as Rust refuses it.
        "fn main() -> i32 { let a = 42; let b = &a as *const i32; let c = *b; c }",
        // A shared reference cannot become a mutable raw pointer.
        "fn main() -> i32 { let a = 42; let b = &a as *mut i32; unsafe { *b } }",
        // An immutable place has no mutable address.
        "fn main() -> i32 { let a = 42; let b = &mut a as *mut i32; unsafe { *b } }",
        // The cast may not retype the pointee.
        "fn main() -> i32 { let a = 42; let b = &a as *const i64; unsafe { *b } }",
        // No integer becomes a pointer, and no non-pointer is dereferenced.
        "fn main() -> i32 { let a = 42; let b = a as *const i32; unsafe { *b } }",
        "fn main() -> i32 { let a = 42; unsafe { *a } }",
        // The frame is static storage, so a self-reachable `fn` is refused.
        "fn main() -> i32 { let a = 42; let b = &a as *const i32;\n\
         let c = unsafe { *b }; if c > 0 { return main(); } c }",
    ] {
        assert!(
            compile_rust(source, CompileOptions::release()).is_err(),
            "{source}"
        );
    }
    // C and C++ name no `unsafe` block and take no address in this subset.
    assert!(
        compile_c(
            "int main(void) { int a = 42; return *&a; }",
            CompileOptions::release()
        )
        .is_err()
    );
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

/// One resolver over an in-memory tree, so the test opens no real file.
struct Tree(&'static [(&'static str, &'static str)]);

impl ::polytime_frontend::IncludeResolver for Tree {
    fn resolve(
        &self,
        path: &str,
        angled: bool,
    ) -> Option<::polytime_frontend::Include> {
        self.0
            .iter()
            .find(|(name, _)| !angled && *name == path)
            .map(|(name, contents)| ::polytime_frontend::Include {
                contents: (*contents).to_owned(),
                path: (*name).to_owned(),
            })
    }
}

#[test]
fn c_include_units_execute_and_recover_their_exact_bytes() {
    const LANE: &str = "#ifndef LANE_H\r\n#define LANE_H\r\n\r\n#define LANES 3\r\n#define SCALE(v) ((v) * LANES)\r\n\r\n#endif\r\n";
    const SHIFT: &str =
        "#pragma once\n/* one lane shift */\n#define SHIFT(v) ((v) << 2)\n";
    const PRIMARY: &str = "#include <stdint.h>\n#include \"lane.h\"\n#include \"shift.h\"\n#include \"lane.h\"\n\nuint64_t blend(uint64_t a, uint64_t b) {\n#if defined(LANE_H) && LANES > 2\n    return (SCALE(a) + SHIFT(b)) ^ 23130;\n#else\n    return 0;\n#endif\n}\n";

    let tree = Tree(&[("lane.h", LANE), ("shift.h", SHIFT)]);
    let module = assert_roundtrip(
        compile_c_with_includes(PRIMARY, CompileOptions::debug(), &tree)
            .unwrap(),
    );

    // Every opened unit is retained byte-exactly, CRLF and all, so the
    // `#include` lines and the units they named both recover.
    assert_eq!(module.sources().len(), 3);
    for (index, (path, contents)) in
        [("module.c", PRIMARY), ("lane.h", LANE), ("shift.h", SHIFT)]
            .into_iter()
            .enumerate()
    {
        assert_eq!(module.sources()[index].path(), path);
        assert_eq!(module.sources()[index].contents(), contents.as_bytes());
        assert_eq!(module.sources()[index].language(), SourceLanguage::C);
    }

    // The header's macros really drove the compile: (7*3 + (5<<2)) ^ 23130.
    let mut runtime = interpreter(&module);
    let value = runtime
        .invoke_entry(&[Value::u64(7), Value::u64(5)])
        .unwrap()
        .unwrap();
    assert_eq!(value.as_u64(0, 0).unwrap(), 23155);

    // A release artifact keeps no unit at all, exactly as one source does.
    let release =
        compile_c_with_includes(PRIMARY, CompileOptions::release(), &tree)
            .unwrap();
    assert!(release.sources().is_empty());
    assert_eq!(release.functions()[0].code(), module.functions()[0].code());
}

#[test]
fn cpp_include_units_are_retained_and_unresolved_ones_stay_trivia() {
    const GUARD: &str = "#pragma once\n#define MASK 255UL\n";
    let source = "#include <cstdint>\n#include \"guard.hpp\"\nconstexpr unsigned long mix(unsigned long v) noexcept { return v & MASK; }\n";
    let module = assert_roundtrip(
        compile_cpp_with_includes(
            source,
            CompileOptions::debug(),
            &Tree(&[("guard.hpp", GUARD)]),
        )
        .unwrap(),
    );

    // `<cstdint>` resolved to nothing, so it stayed trivia and opened no unit.
    assert_eq!(module.sources().len(), 2);
    assert_eq!(module.sources()[0].contents(), source.as_bytes());
    assert_eq!(module.sources()[1].path(), "guard.hpp");
    assert_eq!(module.sources()[1].contents(), GUARD.as_bytes());

    let mut runtime = interpreter(&module);
    let value = runtime
        .invoke_entry(&[Value::u64(0x1234)])
        .unwrap()
        .unwrap();
    assert_eq!(value.as_u64(0, 0).unwrap(), 0x34);
}

#[test]
fn c_and_rust_compound_assignments_fold_into_one_assignment() {
    // Each operator is exercised once, so `op=` cannot drift from `op`.
    let c = "uint64_t fold(uint64_t a, uint64_t b) {\n\
        uint64_t x = a;\n\
        x += b; x -= 1; x *= 3; x /= 2; x %= 1000;\n\
        x <<= 2; x >>= 1; x &= 4095; x |= 16; x ^= 5;\n\
        return x;\n\
    }";
    let module =
        assert_roundtrip(compile_c(c, CompileOptions::debug()).unwrap());
    let mut runtime = interpreter(&module);
    let folded = runtime
        .invoke_entry(&[Value::u64(10), Value::u64(4)])
        .unwrap()
        .unwrap()
        .as_u64(0, 0)
        .unwrap();

    let mut x: u64 = 10;
    x += 4;
    x -= 1;
    x *= 3;
    x /= 2;
    x %= 1000;
    x <<= 2;
    x >>= 1;
    x &= 4095;
    x |= 16;
    x ^= 5;
    assert_eq!(folded, x);

    // Rust spells the same statement, and both reduce to one `Assign`.
    let rust = "pub fn fold(a: u64, b: u64) -> u64 { let mut x: u64 = a; x += b; x <<= 2; x }";
    let rust = assert_roundtrip(
        compile_rust(rust, CompileOptions::release()).unwrap(),
    );
    let mut runtime = interpreter(&rust);
    let value = runtime
        .invoke_entry(&[Value::u64(10), Value::u64(4)])
        .unwrap()
        .unwrap();
    assert_eq!(value.as_u64(0, 0).unwrap(), (10 + 4) << 2);
}
