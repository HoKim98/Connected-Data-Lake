extern crate std;

use alloc::{format, string::String, vec, vec::Vec};

use crate::{
    emit::rust::{
        CanonicalModule, RegisterNames, RustEmitMode, RustEmitter,
        emit_structural,
    },
    graph::{
        BasicBlock, BinaryOperator, CompareOperator, DebugProjection,
        DebugRange, DebugScope, DebugSource, DebugVariable, Function,
        Immediate, Instruction, MemoryAddress, MemoryWidth, Module, Operand,
        Signature, Terminator, ValueType,
    },
};

#[test]
fn exact_mode_uses_typed_bindings_not_embedded_source() {
    let mut function = Function::new(
        "entry",
        Signature {
            params: vec![],
            returns: vec![ValueType::I32],
        },
    );
    function.registers.push(ValueType::I32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Const {
            dst: 0,
            value: Immediate::I32(7),
        }],
        Terminator::Return(vec![0]),
    ));
    function.set_debug(
        vec![DebugScope { parent: None }],
        vec![DebugVariable {
            name: "answer".into(),
            scope: 0,
            local: 1,
            register: Some(0),
            projections: Vec::new(),
            ranges: vec![DebugRange { start: 0, end: 2 }],
        }],
    );
    let module = Module {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: Some(DebugSource {
            rust: b"compile_error!(\"embedded source replayed\");".to_vec(),
            mappings: vec![],
        }),
    };
    let source = RustEmitter.emit(&module, RustEmitMode::ExactDebug).unwrap();
    assert!(source.starts_with("#![no_std]"));
    assert!(source.contains("let mut answer: i32 = 0_i32;"));
    assert!(!source.contains("embedded source replayed"));
    assert_rustc_accepts(&source, "typed-exact-debug");

    let mut malformed = module;
    malformed.functions[0].debug_variables[0].ranges[0].end = 3;
    assert_eq!(
        RustEmitter
            .emit(&malformed, RustEmitMode::ExactDebug)
            .unwrap_err()
            .kind(),
        crate::ErrorKind::InvalidEntry,
    );
}

#[test]
#[rustfmt::skip]
fn structural_mode_emits_no_std_function() {
    let mut function = Function::new("entry", Signature::default());
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
    let module = Module {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: None,
    };
    let source =
        RustEmitter.emit(&module, RustEmitMode::Structural).unwrap();
    assert!(source.starts_with("#![no_std]"));
    assert!(source.contains("use core::convert::TryFrom;"));
    assert!(source.contains("pub fn polyasm_fn_0"));
    assert!(source.contains("pub const POLYASM_ENTRY: u32 = 0;"));
    assert!(source.contains(
        "pub fn polyasm_entry(__memory: &mut [u8]) {\n    polyasm_fn_0(__memory)"
    ));
}

#[test]
fn structural_mode_reads_only_the_canonical_module() {
    let mut function = Function::new(
        "entry",
        Signature {
            params: vec![],
            returns: vec![ValueType::I32],
        },
    );
    function.registers.push(ValueType::I32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Const {
            dst: 0,
            value: Immediate::I32(7),
        }],
        Terminator::Return(vec![0]),
    ));
    let mut source = Module {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: Some(DebugSource {
            rust: b"debug-is-consumed-before-canonical-emission".to_vec(),
            mappings: vec![],
        }),
    };
    let canonical = CanonicalModule::new(&source).unwrap();
    assert!(canonical.module().debug.is_none());
    source.functions[0].blocks[0].instructions[0] = Instruction::Const {
        dst: 0,
        value: Immediate::I32(41),
    };

    let emitted =
        emit_structural(canonical.module(), &RegisterNames::recover(&source))
            .unwrap();
    assert!(emitted.contains("r0 = 7_i32;"));
    assert!(!emitted.contains("r0 = 41_i32;"));
}

#[test]
fn structural_reassigned_parameter_and_symbol_comment_compile() {
    let mut function = Function::new(
        "entry\ncompile_error!(\"injected symbol\");",
        Signature {
            params: vec![ValueType::I32],
            returns: vec![ValueType::I32],
        },
    );
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Const {
            dst: 0,
            value: Immediate::I32(7),
        }],
        Terminator::Return(vec![0]),
    ));
    let source = RustEmitter
        .emit(
            &Module {
                functions: vec![function],
                entry: Some(0),
                memory_pages: 1,
                debug: None,
            },
            RustEmitMode::Structural,
        )
        .unwrap();
    assert!(source.contains(
        "// Original symbol: entry\\ncompile_error!(\\\"injected symbol\\\");"
    ));
    assert!(source.contains("mut r0: i32"));
    assert!(!source.contains("\ncompile_error!"));
    assert_rustc_accepts(&source, "reassigned-parameter");
}

#[test]
fn structural_signed_division_preserves_overflow_traps() {
    let mut function = Function::new(
        "divide",
        Signature {
            params: vec![ValueType::I64, ValueType::I64],
            returns: vec![ValueType::I64],
        },
    );
    function.registers.push(ValueType::I64);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Binary {
            operator: BinaryOperator::DivSigned,
            ty: ValueType::I64,
            dst: 2,
            lhs: Operand::Register(0),
            rhs: Operand::Register(1),
        }],
        Terminator::Return(vec![2]),
    ));
    let source = RustEmitter
        .emit(
            &Module {
                functions: vec![function],
                entry: Some(0),
                memory_pages: 1,
                debug: None,
            },
            RustEmitMode::Structural,
        )
        .unwrap();
    assert!(source.contains("r2 = (r0 / r1);"));
    assert!(!source.contains("wrapping_div"));
}

#[test]
fn structural_float_comparison_uses_float_ordering() {
    let mut function = Function::new(
        "less",
        Signature {
            params: vec![ValueType::F32, ValueType::F32],
            returns: vec![ValueType::I32],
        },
    );
    function.registers.push(ValueType::I32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Compare {
            operator: CompareOperator::LessUnsigned,
            ty: ValueType::F32,
            dst: 2,
            lhs: Operand::Register(0),
            rhs: Operand::Register(1),
        }],
        Terminator::Return(vec![2]),
    ));
    let source = RustEmitter
        .emit(
            &Module {
                functions: vec![function],
                entry: Some(0),
                memory_pages: 1,
                debug: None,
            },
            RustEmitMode::Structural,
        )
        .unwrap();
    assert!(source.contains("u32::from((r0 < r1))"));
}

#[test]
fn structural_syscall_uses_a_directional_host_trait() {
    let mut function = Function::new(
        "read",
        Signature {
            params: vec![ValueType::U64; 4],
            returns: vec![ValueType::U64],
        },
    );
    function.registers.push(ValueType::U64);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Syscall {
            number: ::polyasm::Syscall::EdmaRead as u16,
            args: vec![0, 1, 2, 3],
            results: vec![4],
        }],
        Terminator::Return(vec![4]),
    ));
    let source = RustEmitter
        .emit(
            &Module {
                functions: vec![function],
                entry: Some(0),
                memory_pages: 1,
                debug: None,
            },
            RustEmitMode::Structural,
        )
        .unwrap();
    assert!(source.contains("pub trait PolytimeHost"));
    assert!(source.contains("memory: &mut [u8]"));
    assert!(source.contains("__host.edma_read(r0, r1"));
    assert!(source.contains("assert!(__transferred <= r3"));
    assert!(source.contains(
        "pub fn polyasm_entry<H: PolytimeHost + ?Sized>(__host: &mut H, __memory: &mut [u8], r0: u64, r1: u64, r2: u64, r3: u64) -> u64"
    ));
}

#[test]
#[rustfmt::skip]
fn structural_memory_is_safe_and_compiles() {
    let mut function = Function::new(
        "memory",
        Signature {
            params: vec![ValueType::U64, ValueType::U32],
            returns: vec![ValueType::U32],
        },
    );
    function.registers.push(ValueType::U32);
    function.blocks.push(BasicBlock::new(
        vec![
            Instruction::Store {
                order: ::polyasm::ByteOrder::Big,
                width: MemoryWidth::U32,
                address: MemoryAddress::Register {
                    base: 0,
                    offset: 4,
                    upper_bound: None,
                },
                src: 1,
            },
            Instruction::Load {
                order: ::polyasm::ByteOrder::Big,
                ty: ValueType::U32,
                width: MemoryWidth::U32,
                dst: 2,
                address: MemoryAddress::Register {
                    base: 0,
                    offset: 4,
                    upper_bound: None,
                },
            },
        ],
        Terminator::Return(vec![2]),
    ));
    let module = Module {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: None,
    };
    let source =
        RustEmitter.emit(&module, RustEmitMode::Structural).unwrap();
    assert!(!source.contains("unsafe"));
    assert!(source.contains("__polyasm_store_big(__memory"));
    assert!(source.contains("__polyasm_load_big(__memory"));

    assert_rustc_accepts(&source, "memory");
}

#[test]
fn structural_mode_restores_debug_let_identifiers() {
    let mut function = Function::new(
        "entry",
        Signature {
            params: vec![],
            returns: vec![ValueType::I32],
        },
    );
    function.registers.push(ValueType::I32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Const {
            dst: 0,
            value: Immediate::I32(7),
        }],
        Terminator::Return(vec![0]),
    ));
    function.set_debug(
        vec![DebugScope { parent: None }],
        vec![DebugVariable {
            name: "answer".into(),
            scope: 0,
            local: 1,
            register: Some(0),
            projections: Vec::new(),
            ranges: vec![DebugRange { start: 0, end: 2 }],
        }],
    );
    let source = RustEmitter
        .emit(
            &Module {
                functions: vec![function],
                entry: Some(0),
                memory_pages: 1,
                debug: Some(DebugSource {
                    rust: b"let token_guess_must_not_win = 0;".to_vec(),
                    mappings: vec![],
                }),
            },
            RustEmitMode::Structural,
        )
        .unwrap();
    assert!(source.contains("let mut answer: i32 = 0_i32;"), "{source}");
    assert!(source.contains("answer = 7_i32;"), "{source}");
    assert!(!source.contains("r0"), "{source}");
    assert_rustc_accepts(&source, "restored-let-identifier");
}

#[test]
fn structural_mode_restores_shadowed_projected_bindings() {
    let mut function = Function::new(
        "entry",
        Signature {
            params: vec![],
            returns: vec![ValueType::I32],
        },
    );
    function.registers.extend([ValueType::I32, ValueType::I32]);
    function.blocks.push(BasicBlock::new(
        vec![
            Instruction::Const {
                dst: 0,
                value: Immediate::I32(7),
            },
            Instruction::Const {
                dst: 1,
                value: Immediate::I32(9),
            },
        ],
        Terminator::Return(vec![0]),
    ));
    function.set_debug(
        vec![DebugScope { parent: None }, DebugScope { parent: Some(0) }],
        vec![
            DebugVariable {
                name: "shadow".into(),
                scope: 0,
                local: 1,
                register: Some(0),
                projections: vec![DebugProjection::Field(0)],
                ranges: vec![DebugRange { start: 0, end: 3 }],
            },
            DebugVariable {
                name: "shadow".into(),
                scope: 1,
                local: 2,
                register: Some(1),
                projections: vec![DebugProjection::Field(1)],
                ranges: vec![DebugRange { start: 1, end: 2 }],
            },
        ],
    );
    let source = RustEmitter
        .emit(
            &Module {
                functions: vec![function],
                entry: Some(0),
                memory_pages: 1,
                debug: None,
            },
            RustEmitMode::Structural,
        )
        .unwrap();
    assert!(source.contains("shadow__field0 = 7_i32;"), "{source}");
    assert!(source.contains("shadow__field1 = 9_i32;"), "{source}");
    assert!(!source.contains("r0"), "{source}");
    assert!(!source.contains("r1"), "{source}");
    assert_rustc_accepts(&source, "shadowed-projected-bindings");
}

#[test]
fn structural_names_follow_live_ranges_and_refuse_ambiguity() {
    let mut function = Function::new(
        "entry",
        Signature {
            params: vec![],
            returns: vec![ValueType::I32],
        },
    );
    function.registers.extend([ValueType::I32; 3]);
    function.blocks.push(BasicBlock::new(
        vec![
            Instruction::Const {
                dst: 0,
                value: Immediate::I32(7),
            },
            Instruction::Const {
                dst: 1,
                value: Immediate::I32(9),
            },
            Instruction::Const {
                dst: 2,
                value: Immediate::I32(11),
            },
        ],
        Terminator::Return(vec![0]),
    ));
    function.set_debug(
        vec![DebugScope { parent: None }, DebugScope { parent: Some(0) }],
        vec![
            DebugVariable {
                name: "type".into(),
                scope: 0,
                local: 1,
                register: Some(0),
                projections: Vec::new(),
                ranges: vec![DebugRange { start: 0, end: 4 }],
            },
            DebugVariable {
                name: "stale".into(),
                scope: 0,
                local: 2,
                register: Some(1),
                projections: Vec::new(),
                ranges: vec![DebugRange { start: 0, end: 1 }],
            },
            DebugVariable {
                name: "live".into(),
                scope: 0,
                local: 2,
                register: Some(1),
                projections: Vec::new(),
                ranges: vec![DebugRange { start: 1, end: 2 }],
            },
            DebugVariable {
                name: "left".into(),
                scope: 0,
                local: 3,
                register: Some(2),
                projections: Vec::new(),
                ranges: vec![DebugRange { start: 2, end: 3 }],
            },
            DebugVariable {
                name: "right".into(),
                scope: 1,
                local: 4,
                register: Some(2),
                projections: Vec::new(),
                ranges: vec![DebugRange { start: 2, end: 3 }],
            },
        ],
    );
    let source = RustEmitter
        .emit(
            &Module {
                functions: vec![function],
                entry: Some(0),
                memory_pages: 1,
                debug: None,
            },
            RustEmitMode::Structural,
        )
        .unwrap();
    assert!(source.contains("r#type = 7_i32;"), "{source}");
    assert!(source.contains("live = 9_i32;"), "{source}");
    assert!(source.contains("r2 = 11_i32;"), "{source}");
    assert!(!source.contains("stale ="), "{source}");
    assert!(!source.contains("left ="), "{source}");
    assert!(!source.contains("right ="), "{source}");
    assert_rustc_accepts(&source, "live-unambiguous-names");
}

fn assert_rustc_accepts(source: &str, name: &str) {
    use std::{fs, process::Command};

    let directory = std::env::temp_dir().join(format!(
        "polyasm-rust-emitter-{}-{name}",
        std::process::id()
    ));
    fs::create_dir_all(&directory).unwrap();
    let input = directory.join("lib.rs");
    let output = directory.join("lib.rlib");
    fs::write(&input, source).unwrap();
    let result = Command::new("rustc")
        .arg("--crate-type=lib")
        .arg(&input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}
