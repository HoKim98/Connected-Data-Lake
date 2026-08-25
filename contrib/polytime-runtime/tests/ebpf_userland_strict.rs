#![cfg(feature = "compiler")]

use polyasm::{
    ALWAYS_CAPABILITY_MASK, AlwaysScope, AlwaysScopeKind, ByteOrder, Function,
    Instruction as PolyasmInstruction, Module, Opcode, ValueType,
};
use polytime_compiler::emit::ebpf::{
    USER_EBPF_LOAD_BIG_HELPER, USER_EBPF_LOAD_HELPER,
    USER_EBPF_STORE_BIG_HELPER, USER_EBPF_STORE_HELPER,
};
use polytime_runtime::{
    EbpfFixedMemoryExecutor, ErrorKind, GuestMemory, HybridExecutor,
    LinearMemory, UnsupportedHost, Value,
};

const BPF_ADD64_REGISTER: u8 = 0x0f;
const BPF_CALL: u8 = 0x85;
const BPF_CALL_REGISTER: u8 = 0x8d;
const BPF_EXIT: u8 = 0x95;
const BPF_JA: u8 = 0x05;
const BPF_JEQ_IMMEDIATE: u8 = 0x15;
const BPF_LOAD_BYTE: u8 = 0x71;
const BPF_LOAD_DWORD: u8 = 0x79;
const BPF_LOAD_IMMEDIATE_DWORD: u8 = 0x18;
const BPF_MOVE64_IMMEDIATE: u8 = 0xb7;
const BPF_MOVE64_REGISTER: u8 = 0xbf;
const BPF_STORE_BYTE_IMMEDIATE: u8 = 0x72;
const BPF_STORE_DWORD_IMMEDIATE: u8 = 0x7a;

#[derive(Copy, Clone)]
struct Instruction {
    code: u8,
    dst: u8,
    immediate: i32,
    offset: i16,
    src: u8,
}

impl Instruction {
    const fn new(
        code: u8,
        dst: u8,
        src: u8,
        offset: i16,
        immediate: i32,
    ) -> Self {
        Self {
            code,
            dst,
            immediate,
            offset,
            src,
        }
    }

    fn encode(self, output: &mut Vec<u8>) {
        output.push(self.code);
        output.push(self.src << 4 | self.dst);
        output.extend_from_slice(&self.offset.to_le_bytes());
        output.extend_from_slice(&self.immediate.to_le_bytes());
    }
}

#[test]
fn instruction_and_execution_limits_fail_closed_at_exact_boundaries() {
    let mut accepted =
        vec![Instruction::new(BPF_MOVE64_IMMEDIATE, 0, 0, 0, 42); 4_095];
    accepted.push(Instruction::new(BPF_EXIT, 0, 0, 0, 0));
    assert_eq!(execute(&accepted, 0).unwrap(), 42);

    let mut excessive = accepted;
    excessive.push(Instruction::new(BPF_EXIT, 0, 0, 0, 0));
    assert_error(&excessive, 0, ErrorKind::UnsupportedInstruction, 0);

    assert_error(
        &[Instruction::new(BPF_JA, 0, 0, -1, 0)],
        0,
        ErrorKind::FuelExhausted,
        0,
    );
    assert_error(
        &[Instruction::new(BPF_CALL, 0, 1, 0, -1)],
        0,
        ErrorKind::CallDepthExceeded,
        0,
    );
}

#[test]
fn malformed_code_and_dynamic_initialization_fail_before_unsafe_use() {
    let malformed_lddw =
        [Instruction::new(BPF_LOAD_IMMEDIATE_DWORD, 0, 0, 0, 1)];
    assert_error(&malformed_lddw, 0, ErrorKind::Trap, 0);

    let invalid_lddw = [
        Instruction::new(BPF_LOAD_IMMEDIATE_DWORD, 0, 0, 0, 1),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(&invalid_lddw, 0, ErrorKind::UnsupportedInstruction, 0);

    let invalid_jump = [
        Instruction::new(BPF_JA, 0, 0, 1, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(&invalid_jump, 0, ErrorKind::Trap, 0);

    let uninitialized_register = [
        Instruction::new(BPF_MOVE64_REGISTER, 0, 3, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(&uninitialized_register, 0, ErrorKind::InvalidArgument, 0);

    let uninitialized_stack = [
        Instruction::new(BPF_LOAD_DWORD, 0, 10, -8, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(&uninitialized_stack, 0, ErrorKind::MemoryOutOfBounds, 0);
}

#[test]
fn fixed_input_window_is_checked_before_execution() {
    let code = [
        Instruction::new(BPF_MOVE64_IMMEDIATE, 0, 0, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(
        &code,
        ::polytime_runtime::PAGE_SIZE + 1,
        ErrorKind::MemoryOutOfBounds,
        0,
    );
}

#[test]
fn raw_conformance_never_activates_private_fixed_memory_helpers() {
    let mut cases = 0;
    for (load, store) in [
        (USER_EBPF_LOAD_HELPER, USER_EBPF_STORE_HELPER),
        (USER_EBPF_LOAD_BIG_HELPER, USER_EBPF_STORE_BIG_HELPER),
    ] {
        for width in [1_i16, 2, 4, 8] {
            let input_len = width as usize - 1;
            let load_attempt = [
                Instruction::new(BPF_MOVE64_IMMEDIATE, 0, 0, 0, 0),
                Instruction::new(BPF_CALL, 0, 0, width, load),
                Instruction::new(BPF_EXIT, 0, 0, 0, 0),
            ];
            assert_error(
                &load_attempt,
                input_len,
                ErrorKind::UnsupportedInstruction,
                1,
            );
            cases += 1;

            let store_attempt = [
                Instruction::new(BPF_MOVE64_IMMEDIATE, 0, 0, 0, 0),
                Instruction::new(BPF_MOVE64_IMMEDIATE, 1, 0, 0, 42),
                Instruction::new(BPF_CALL, 0, 1, width, store),
                Instruction::new(BPF_EXIT, 0, 0, 0, 0),
            ];
            let mut code = Vec::new();
            for instruction in store_attempt {
                instruction.encode(&mut code);
            }
            let mut memory = LinearMemory::new(1).unwrap();
            let error = EbpfFixedMemoryExecutor
                .execute(&code, &mut memory, input_len)
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::UnsupportedInstruction);
            assert_eq!(error.pc(), 2);
            assert!(memory.as_slice().iter().all(|&byte| byte == 0));
            cases += 1;
        }
    }
    assert_eq!(cases, 16);
}

#[test]
fn raw_conformance_treats_private_ids_as_opaque_standard_helpers() {
    for helper in [
        USER_EBPF_LOAD_HELPER,
        USER_EBPF_STORE_HELPER,
        USER_EBPF_LOAD_BIG_HELPER,
        USER_EBPF_STORE_BIG_HELPER,
    ] {
        let code = [
            Instruction::new(BPF_MOVE64_IMMEDIATE, 0, 0, 0, 42),
            Instruction::new(BPF_CALL, 0, 0, 0, helper),
            Instruction::new(BPF_EXIT, 0, 0, 0, 0),
        ];
        assert_eq!(execute(&code, 0), Ok(0));
    }
}

#[test]
fn standard_calls_invalidate_caller_saved_registers_only() {
    let helper = [
        Instruction::new(BPF_CALL, 0, 0, 0, 1),
        Instruction::new(BPF_MOVE64_REGISTER, 0, 1, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(&helper, 0, ErrorKind::InvalidArgument, 1);

    let callx = [
        Instruction::new(BPF_MOVE64_IMMEDIATE, 6, 0, 0, 7),
        Instruction::new(BPF_CALL_REGISTER, 6, 0, 0, 0),
        Instruction::new(BPF_MOVE64_REGISTER, 0, 1, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(&callx, 0, ErrorKind::InvalidArgument, 2);

    let preserved = [
        Instruction::new(BPF_MOVE64_IMMEDIATE, 6, 0, 0, 42),
        Instruction::new(BPF_CALL, 0, 0, 0, 1),
        Instruction::new(BPF_MOVE64_REGISTER, 0, 6, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_eq!(execute(&preserved, 0), Ok(42));
}

#[test]
fn local_call_cannot_read_or_write_a_caller_stack_frame() {
    let cross_frame_read = [
        Instruction::new(BPF_STORE_DWORD_IMMEDIATE, 10, 0, -8, 7),
        Instruction::new(BPF_CALL, 0, 1, 0, 2),
        Instruction::new(BPF_MOVE64_IMMEDIATE, 0, 0, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
        Instruction::new(BPF_LOAD_DWORD, 0, 10, 504, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(&cross_frame_read, 0, ErrorKind::MemoryOutOfBounds, 4);

    let cross_frame_write = [
        Instruction::new(BPF_STORE_DWORD_IMMEDIATE, 10, 0, -8, 7),
        Instruction::new(BPF_CALL, 0, 1, 0, 2),
        Instruction::new(BPF_LOAD_DWORD, 0, 10, -8, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
        Instruction::new(BPF_STORE_DWORD_IMMEDIATE, 10, 0, 504, 42),
        Instruction::new(BPF_MOVE64_IMMEDIATE, 0, 0, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(&cross_frame_write, 0, ErrorKind::MemoryOutOfBounds, 4);
}

#[test]
fn current_stack_frame_accepts_both_exact_byte_boundaries() {
    let code = [
        Instruction::new(BPF_STORE_BYTE_IMMEDIATE, 10, 0, -512, 20),
        Instruction::new(BPF_STORE_BYTE_IMMEDIATE, 10, 0, -1, 22),
        Instruction::new(BPF_LOAD_BYTE, 0, 10, -512, 0),
        Instruction::new(BPF_LOAD_BYTE, 1, 10, -1, 0),
        Instruction::new(BPF_ADD64_REGISTER, 0, 1, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_eq!(execute(&code, 0).unwrap(), 42);
}

#[test]
fn reused_call_depth_cannot_observe_a_previous_callee_stack() {
    let code = [
        Instruction::new(BPF_MOVE64_IMMEDIATE, 1, 0, 0, 1),
        Instruction::new(BPF_CALL, 0, 1, 0, 4),
        Instruction::new(BPF_MOVE64_IMMEDIATE, 1, 0, 0, 0),
        Instruction::new(BPF_CALL, 0, 1, 0, 2),
        Instruction::new(BPF_MOVE64_IMMEDIATE, 0, 0, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
        Instruction::new(BPF_JEQ_IMMEDIATE, 1, 0, 1, 0),
        Instruction::new(BPF_STORE_DWORD_IMMEDIATE, 10, 0, -8, 42),
        Instruction::new(BPF_LOAD_DWORD, 0, 10, -8, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(&code, 0, ErrorKind::MemoryOutOfBounds, 8);
}

#[test]
fn local_call_invalidates_caller_saved_values_and_requires_a_result() {
    let caller_saved = [
        Instruction::new(BPF_MOVE64_IMMEDIATE, 1, 0, 0, 42),
        Instruction::new(BPF_CALL, 0, 1, 0, 2),
        Instruction::new(BPF_MOVE64_REGISTER, 0, 1, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
        Instruction::new(BPF_MOVE64_IMMEDIATE, 0, 0, 0, 7),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(&caller_saved, 0, ErrorKind::InvalidArgument, 2);

    let stale_result = [
        Instruction::new(BPF_MOVE64_IMMEDIATE, 0, 0, 0, 42),
        Instruction::new(BPF_CALL, 0, 1, 0, 1),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_error(&stale_result, 0, ErrorKind::InvalidArgument, 3);
}

#[test]
fn valid_nested_calls_keep_three_stack_frames_independent() {
    let code = [
        Instruction::new(BPF_STORE_DWORD_IMMEDIATE, 10, 0, -8, 10),
        Instruction::new(BPF_CALL, 0, 1, 0, 3),
        Instruction::new(BPF_LOAD_DWORD, 1, 10, -8, 0),
        Instruction::new(BPF_ADD64_REGISTER, 0, 1, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
        Instruction::new(BPF_STORE_DWORD_IMMEDIATE, 10, 0, -8, 20),
        Instruction::new(BPF_CALL, 0, 1, 0, 3),
        Instruction::new(BPF_LOAD_DWORD, 1, 10, -8, 0),
        Instruction::new(BPF_ADD64_REGISTER, 0, 1, 0, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
        Instruction::new(BPF_STORE_DWORD_IMMEDIATE, 10, 0, -8, 30),
        Instruction::new(BPF_LOAD_DWORD, 0, 10, -8, 0),
        Instruction::new(BPF_EXIT, 0, 0, 0, 0),
    ];
    assert_eq!(execute(&code, 0).unwrap(), 60);
}

#[test]
fn closed_user_abi_executes_i64_and_all_eight_parameter_slots() {
    let mut signed = Module::new(1);
    signed.push_function(explicit_function(
        "signed_i64",
        vec![ValueType::I64],
        Some(ValueType::I64),
        vec![ValueType::I64; 2],
        vec![
            PolyasmInstruction::unary(Opcode::Move, ValueType::I64, 1, 0),
            PolyasmInstruction::return_(ValueType::I64, 1),
        ],
    ));
    let mut executor = HybridExecutor::new_user_ebpf(
        &signed,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
    )
    .unwrap();
    assert_eq!(
        executor.invoke_entry(&[Value::i64(i64::MIN + 7)]),
        Ok(vec![Value::i64(i64::MIN + 7)])
    );
    assert_eq!(executor.last_stats().offloaded_regions, 1);
    assert_eq!(executor.last_stats().fallback_regions, 0);

    let parameters = vec![
        ValueType::I32,
        ValueType::I64,
        ValueType::U32,
        ValueType::U64,
        ValueType::I32,
        ValueType::I64,
        ValueType::U32,
        ValueType::U64,
    ];
    let mut maximum = Module::new(1);
    let mut registers = parameters.clone();
    registers.push(ValueType::U64);
    maximum.push_function(explicit_function(
        "eight_parameters",
        parameters.clone(),
        Some(ValueType::U64),
        registers,
        vec![
            PolyasmInstruction::unary(Opcode::Move, ValueType::U64, 8, 7),
            PolyasmInstruction::return_(ValueType::U64, 8),
        ],
    ));
    let mut executor = HybridExecutor::new_user_ebpf(
        &maximum,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
    )
    .unwrap();
    let arguments = [
        Value::i32(-1),
        Value::i64(-2),
        Value::u32(3),
        Value::u64(4),
        Value::i32(-5),
        Value::i64(-6),
        Value::u32(7),
        Value::u64(u64::MAX - 8),
    ];
    assert_eq!(
        executor.invoke_entry(&arguments),
        Ok(vec![Value::u64(u64::MAX - 8)])
    );
    assert_eq!(executor.last_stats().offloaded_regions, 1);
    assert_eq!(executor.last_stats().fallback_regions, 0);
}

#[test]
fn fixed_guest_helpers_preserve_both_orders_and_scalar_widths() {
    for (order, ty, bits) in [
        (ByteOrder::Little, ValueType::U32, 0x0102_0304),
        (ByteOrder::Big, ValueType::U32, 0x1122_3344),
        (
            ByteOrder::Little,
            ValueType::U64,
            0x0102_0304_0506_0708_u64 as i64,
        ),
        (
            ByteOrder::Big,
            ValueType::U64,
            0x8877_6655_4433_2211_u64 as i64,
        ),
    ] {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "fixed_memory",
            vec![],
            Some(ty),
            vec![ValueType::U64, ty, ty],
            vec![
                PolyasmInstruction::constant(ValueType::U64, 0, 16),
                PolyasmInstruction::constant(ty, 1, bits),
                PolyasmInstruction::store(order, ty, 0, 1, 0),
                PolyasmInstruction::load(order, ty, 2, 0, 0),
                PolyasmInstruction::return_(ty, 2),
            ],
        ));
        let mut executor = HybridExecutor::new_user_ebpf(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();
        let expected = Value::from_bits(ty, bits as u64);
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![expected]));
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.last_stats().fallback_regions, 0);
        let width = ty.bytes();
        let expected_bytes = match order {
            ByteOrder::Little => bits.to_le_bytes(),
            ByteOrder::Big => bits.to_be_bytes(),
        };
        let start = match order {
            ByteOrder::Little => 0,
            ByteOrder::Big => 8 - width,
        };
        assert_eq!(
            &executor.memory().as_slice()[16..16 + width],
            &expected_bytes[start..start + width]
        );
    }
}

fn assert_error(
    instructions: &[Instruction],
    input_len: usize,
    kind: ErrorKind,
    pc: u32,
) {
    let error = execute(instructions, input_len).unwrap_err();
    assert_eq!(error.kind(), kind);
    assert_eq!(error.pc(), pc);
}

fn execute(
    instructions: &[Instruction],
    input_len: usize,
) -> ::polytime_runtime::Result<u64> {
    let mut code = Vec::with_capacity(instructions.len() * 8);
    for instruction in instructions {
        instruction.encode(&mut code);
    }
    let mut memory = LinearMemory::new(1).unwrap();
    EbpfFixedMemoryExecutor.execute(&code, &mut memory, input_len)
}

fn explicit_function(
    name: &str,
    params: Vec<ValueType>,
    result: Option<ValueType>,
    registers: Vec<ValueType>,
    code: Vec<PolyasmInstruction>,
) -> Function {
    let mut function = Function::new(name, params, result, registers, code);
    function.push_always_scope(AlwaysScope::new(
        AlwaysScopeKind::Function,
        u32::MAX,
        u32::MAX,
        ALWAYS_CAPABILITY_MASK,
    ));
    let starts = ::polyasm::always_block_starts(&function)
        .expect("block starts must be representable");
    for (block, &start) in starts.iter().enumerate() {
        let end = starts
            .get(block + 1)
            .copied()
            .unwrap_or(function.code().len() as u32);
        let body_end = end
            - u32::from(
                end.checked_sub(1)
                    .and_then(|pc| function.code().get(pc as usize))
                    .is_some_and(|instruction| {
                        matches!(
                            instruction.opcode,
                            Opcode::Branch
                                | Opcode::BranchIf
                                | Opcode::PortableFallback
                                | Opcode::Return
                                | Opcode::Trap
                        )
                    }),
            );
        for pc in start..body_end {
            function.push_always_scope(AlwaysScope::new(
                AlwaysScopeKind::Statement,
                block as u32,
                pc - start,
                ALWAYS_CAPABILITY_MASK,
            ));
        }
    }
    function
}
