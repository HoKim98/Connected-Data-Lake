extern crate std;

use alloc::{vec, vec::Vec};
use std::{
    io::Write,
    process::{Command, Stdio},
    string::String,
};

use polyasm::Syscall;

use crate::{
    emit::wasm::{ATOMIC_SECTION, ENTRY_SECTION, SYSCALL_SECTION, WasmEmitter},
    graph::{
        AtomicOperator, BasicBlock, BinaryOperator, DebugSource, Function,
        Instruction, MemoryAddress, MemoryWidth, Module, Operand, Signature,
        Terminator, UnaryOperator, ValueType,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

#[test]
fn emits_import_free_fixed_memory_module() {
    let mut function = Function::new("entry", Signature::default());
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
    let module = Module {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 2,
        debug: None,
    };
    let bytes = WasmEmitter.emit(&module).unwrap();
    assert_eq!(&bytes[..8], b"\0asm\x01\0\0\0");
    assert!(!section_ids(&bytes).iter().any(|id| matches!(id, 2 | 7)));
    assert!(bytes.windows(4).any(|window| window == [1, 1, 2, 2]));
    assert!(
        bytes
            .windows(ENTRY_SECTION.len())
            .any(|window| window == ENTRY_SECTION)
    );
    validate_with_wasm_tools(&bytes);
}

#[test]
fn emits_all_wasm_typed_reinterpret_opcodes_for_both_orders() {
    let pairs = [
        (ValueType::F32, ValueType::U32, 0xbc),
        (ValueType::F64, ValueType::U64, 0xbd),
        (ValueType::U32, ValueType::F32, 0xbe),
        (ValueType::U64, ValueType::F64, 0xbf),
    ];
    for order in [::polyasm::ByteOrder::Little, ::polyasm::ByteOrder::Big] {
        for (source, destination, opcode) in pairs {
            let mut function = Function::new(
                "reinterpret",
                Signature {
                    params: vec![source],
                    returns: vec![destination],
                },
            );
            function.registers.push(destination);
            function.blocks.push(BasicBlock::new(
                vec![Instruction::Unary {
                    operator: UnaryOperator::Reinterpret(order),
                    ty: destination,
                    dst: 1,
                    src: 0,
                }],
                Terminator::Return(vec![1]),
            ));
            let module = Module {
                functions: vec![function],
                entry: Some(0),
                memory_pages: 1,
                debug: None,
            };
            let bytes = WasmEmitter.emit(&module).unwrap();
            assert!(bytes.contains(&opcode));
            validate_with_wasm_tools(&bytes);
        }
    }
}

#[test]
fn big_endian_load_and_store_emit_each_width_byte() {
    let mut function = Function::new(
        "big_endian_memory",
        Signature {
            params: vec![ValueType::U32],
            returns: vec![ValueType::U32],
        },
    );
    function.registers.push(ValueType::U32);
    function.blocks.push(BasicBlock::new(
        vec![
            Instruction::Store {
                order: ::polyasm::ByteOrder::Big,
                width: MemoryWidth::U32,
                address: MemoryAddress::Fixed(0),
                src: 0,
            },
            Instruction::Load {
                order: ::polyasm::ByteOrder::Big,
                ty: ValueType::U32,
                width: MemoryWidth::U32,
                dst: 1,
                address: MemoryAddress::Fixed(0),
            },
        ],
        Terminator::Return(vec![1]),
    ));
    let bytes = WasmEmitter
        .emit(&Module {
            functions: vec![function],
            entry: Some(0),
            memory_pages: 1,
            debug: None,
        })
        .unwrap();

    assert!(bytes.iter().filter(|&&byte| byte == 0x3a).count() >= 4);
    assert!(bytes.iter().filter(|&&byte| byte == 0x2d).count() >= 4);
    validate_with_wasm_tools(&bytes);
}

#[test]
fn emitted_bytes_remain_bound_to_the_normalized_memory_graph() {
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
            address: MemoryAddress::Fixed(8),
        }],
        Terminator::Return(vec![0]),
    ));
    let mut source = Module {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: Some(DebugSource {
            rust: b"compiler-authored-debug".to_vec(),
            mappings: vec![],
        }),
    };

    let emission = WasmEmitter.emit_with_graph(&source).unwrap();
    assert_eq!(emission.bytes(), WasmEmitter.emit(&source).unwrap());
    source.functions[0].blocks[0].instructions[0] = Instruction::Nop;

    assert!(matches!(
        emission.graph().functions[0].blocks[0].instructions[0],
        Instruction::Load {
            address: MemoryAddress::Fixed(8),
            ..
        }
    ));
    assert_eq!(
        emission.graph().debug.as_ref().unwrap().rust,
        b"compiler-authored-debug"
    );
}

#[test]
fn records_a_callable_typed_entry_without_imports_or_exports() {
    let mut function = Function::new(
        "add",
        Signature {
            params: vec![ValueType::I32, ValueType::I32],
            returns: vec![ValueType::I32],
        },
    );
    function.registers.push(ValueType::I32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Binary {
            operator: BinaryOperator::Add,
            ty: ValueType::I32,
            dst: 2,
            lhs: Operand::Register(0),
            rhs: Operand::Register(1),
        }],
        Terminator::Return(vec![2]),
    ));
    let module = Module {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: None,
    };
    let bytes = WasmEmitter.emit(&module).unwrap();
    assert!(
        bytes
            .windows(ENTRY_SECTION.len())
            .any(|window| window == ENTRY_SECTION)
    );
    assert!(!section_ids(&bytes).iter().any(|id| matches!(id, 2 | 7)));
    validate_with_wasm_tools(&bytes);
}

#[test]
fn canonicalizes_i64_select_and_branch_conditions() {
    let mut function = Function::new(
        "wide_condition",
        Signature {
            params: vec![ValueType::U64],
            returns: vec![ValueType::I64],
        },
    );
    function
        .registers
        .extend([ValueType::I64, ValueType::I64, ValueType::I64]);
    function.blocks.push(BasicBlock::new(
        vec![
            Instruction::Const {
                dst: 1,
                value: crate::graph::Immediate::I64(20),
            },
            Instruction::Const {
                dst: 2,
                value: crate::graph::Immediate::I64(42),
            },
            Instruction::Select {
                ty: ValueType::I64,
                dst: 3,
                condition: 0,
                when_true: 2,
                when_false: 1,
            },
        ],
        Terminator::Branch {
            condition: 0,
            when_true: 1,
            when_false: 2,
        },
    ));
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Return(vec![3])));
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Return(vec![3])));
    let module = Module {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: None,
    };

    let bytes = WasmEmitter.emit(&module).unwrap();
    let canonical = [0x20, 0x00, 0x42, 0x00, 0x52];
    assert_eq!(
        bytes
            .windows(canonical.len())
            .filter(|window| *window == canonical)
            .count(),
        2
    );
    validate_with_wasm_tools(&bytes);

    let mut invalid_select = module.clone();
    invalid_select.functions[0].signature.params[0] = ValueType::F64;
    invalid_select.functions[0].registers[0] = ValueType::F64;
    assert!(WasmEmitter.emit(&invalid_select).is_err());

    let mut invalid_branch = invalid_select;
    let Instruction::Select { condition, .. } =
        &mut invalid_branch.functions[0].blocks[0].instructions[2]
    else {
        unreachable!()
    };
    *condition = 1;
    assert!(WasmEmitter.emit(&invalid_branch).is_err());
}

#[test]
fn extends_wide_memory_size_results() {
    let functions = [ValueType::I64, ValueType::U64]
        .into_iter()
        .map(|ty| {
            let mut function = Function::new(
                "wide_memory_size",
                Signature {
                    params: vec![],
                    returns: vec![ty],
                },
            );
            function.registers.push(ty);
            function.blocks.push(BasicBlock::new(
                vec![Instruction::MemorySize { dst: 0 }],
                Terminator::Return(vec![0]),
            ));
            function
        })
        .collect();
    let module = Module {
        functions,
        entry: Some(0),
        memory_pages: 2,
        debug: None,
    };

    let bytes = WasmEmitter.emit(&module).unwrap();
    let extension = [0x3f, 0x00, 0xad, 0x21, 0x00];
    assert_eq!(
        bytes
            .windows(extension.len())
            .filter(|window| *window == extension)
            .count(),
        2
    );
    validate_with_wasm_tools(&bytes);
}

#[test]
fn guards_register_address_overflow_before_i32_narrowing() {
    let mut function = Function::new(
        "guarded_load",
        Signature {
            params: vec![ValueType::U32],
            returns: vec![ValueType::U32],
        },
    );
    function.registers.push(ValueType::U32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Load {
            order: ::polyasm::ByteOrder::Little,
            ty: ValueType::U32,
            width: MemoryWidth::U32,
            dst: 1,
            address: MemoryAddress::Register {
                base: 0,
                offset: 1,
                upper_bound: None,
            },
        }],
        Terminator::Return(vec![1]),
    ));
    let module = Module {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: None,
    };
    let bytes = WasmEmitter.emit(&module).unwrap();
    assert!(bytes.contains(&0xad), "i32 addresses must extend to i64");
    assert!(bytes.contains(&0x56), "bounds use unsigned i64 compare");
    assert!(
        bytes
            .windows(4)
            .any(|window| window == [0x04, 0x40, 0x00, 0x0b]),
        "failed address proofs must trap before narrowing"
    );
    validate_with_wasm_tools(&bytes);
}

#[test]
fn emits_import_free_internal_syscall_metadata() {
    let mut function = Function::new(
        "epipe_receive",
        Signature {
            params: vec![ValueType::U64, ValueType::U64, ValueType::U64],
            returns: vec![ValueType::U64],
        },
    );
    function.registers.push(ValueType::U64);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Syscall {
            number: Syscall::EpipeReceive as u16,
            args: vec![0, 1, 2],
            results: vec![3],
        }],
        Terminator::Return(vec![3]),
    ));
    let module = Module {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: None,
    };

    let bytes = WasmEmitter.emit(&module).unwrap();
    assert!(
        bytes
            .windows(SYSCALL_SECTION.len())
            .any(|window| window == SYSCALL_SECTION)
    );
    let mut offset = 8;
    while offset < bytes.len() {
        let section = bytes[offset];
        offset += 1;
        let (len, encoded) = read_u32_leb(&bytes[offset..]);
        offset += encoded;
        assert_ne!(section, 2, "syscalls must not become Wasm imports");
        offset += len.to_usize();
    }
    validate_with_wasm_tools(&bytes);
}

#[test]
fn emits_import_free_internal_atomic_metadata() {
    let mut function = Function::new(
        "atomic",
        Signature {
            params: vec![ValueType::U32],
            returns: vec![ValueType::U32],
        },
    );
    function.registers.push(ValueType::U32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Atomic {
            order: ::polyasm::ByteOrder::Little,
            operator: AtomicOperator::Add,
            width: MemoryWidth::U32,
            dst: 1,
            address: MemoryAddress::Fixed(0),
            src: 0,
            expected: None,
        }],
        Terminator::Return(vec![1]),
    ));
    let module = Module {
        functions: vec![function],
        entry: Some(0),
        memory_pages: 1,
        debug: None,
    };
    let bytes = WasmEmitter.emit(&module).unwrap();
    assert!(
        bytes
            .windows(ATOMIC_SECTION.len())
            .any(|window| window == ATOMIC_SECTION)
    );
    validate_with_wasm_tools(&bytes);
}

fn validate_with_wasm_tools(bytes: &[u8]) {
    let Ok(mut child) = Command::new("wasm-tools")
        .args(["validate", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return;
    };
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn read_u32_leb(bytes: &[u8]) -> (u32, usize) {
    let mut output = 0_u32;
    for (index, &byte) in bytes.iter().enumerate() {
        output |= u32::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return (output, index + 1);
        }
    }
    panic!("truncated section length")
}

fn section_ids(bytes: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    let mut offset = 8;
    while offset < bytes.len() {
        output.push(bytes[offset]);
        offset += 1;
        let (length, encoded) = read_u32_leb(&bytes[offset..]);
        offset += encoded + length.to_usize();
        assert!(offset <= bytes.len(), "Wasm section exceeds artifact");
    }
    output
}
