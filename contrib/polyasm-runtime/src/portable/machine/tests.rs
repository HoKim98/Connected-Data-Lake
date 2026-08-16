use alloc::{vec, vec::Vec};

use super::*;
use crate::{
    PAGE_SIZE,
    portable::{UnsupportedPortableHost, decode, link::RawFunction},
};
use polyasm_format::pulley::AbiParam;

fn program(code: &[u8]) -> Program {
    program_returning(code, Vec::new())
}

fn program_returning(code: &[u8], returns: Vec<AbiParam>) -> Program {
    program_with_signature(code, Vec::new(), returns)
}

fn program_with_signature(
    code: &[u8],
    params: Vec<AbiParam>,
    returns: Vec<AbiParam>,
) -> Program {
    decode::decode(&[RawFunction {
        code: code.to_vec(),
        params,
        record: 0,
        returns,
        start: 0,
    }])
    .unwrap()
}

fn run_wide_integer(
    opcode: u16,
    operands: &[u8],
    constants: &[(u8, u64)],
    result: u8,
) -> u64 {
    let mut code = Vec::new();
    for (register, value) in constants {
        code.extend_from_slice(&[71, *register]);
        code.extend_from_slice(&value.to_le_bytes());
    }
    code.push(220);
    code.extend_from_slice(&opcode.to_le_bytes());
    code.extend_from_slice(operands);
    if result != 0 {
        code.extend_from_slice(&[65, 0, result]);
    }
    code.push(1);

    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;
    invoke(
        &program(&code),
        &mut memory,
        &mut host,
        0,
        &[],
        Limits::default(),
    )
    .unwrap()
}

fn invoke_params(params: Vec<AbiParam>, args: &[u64]) -> Result<u64> {
    let program = program_with_signature(&[1], params, Vec::new());
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;
    invoke(&program, &mut memory, &mut host, 0, args, Limits::default())
}

#[test]
fn executes_predecoded_integer_program() {
    let program = program(&[68, 0, 40, 68, 1, 2, 75, 0, 0x84, 1]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    assert_eq!(
        invoke(
            &program,
            &mut memory,
            &mut host,
            0,
            &[],
            Limits {
                call_depth: 8,
                fuel: 16
            },
        )
        .unwrap(),
        42
    );
}

#[test]
fn mixed_arguments_use_independent_integer_and_float_banks() {
    let f32_bits = u64::from(1.25_f32.to_bits());
    let f64_bits = (-9.5_f64).to_bits();
    let i64_bits = (-17_i64) as u64;
    let params = vec![
        AbiParam::normal(AbiType::F32),
        AbiParam::normal(AbiType::I32),
        AbiParam::normal(AbiType::F64),
        AbiParam::normal(AbiType::I64),
    ];
    let program = program_with_signature(
        &[220, 42, 0, 0, 1, 1],
        params,
        vec![AbiParam::normal(AbiType::F64)],
    );
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    let machine = Machine::new(
        &program,
        &mut memory,
        &mut host,
        0,
        &[f32_bits, 0xfeed_beef, f64_bits, i64_bits],
        Limits::default(),
    )
    .unwrap();

    assert_eq!(&machine.floating[..2], &[f32_bits, f64_bits]);
    assert_eq!(&machine.registers[..2], &[0xfeed_beef, i64_bits]);
    assert_eq!(machine.run().unwrap().0, f64_bits);
}

#[test]
fn entry_signature_rejects_arity_and_unrepresentable_types() {
    let i64_param = vec![AbiParam::normal(AbiType::I64)];

    assert!(invoke_params(Vec::new(), &[]).is_ok());
    for args in [&[][..], &[1, 2][..]] {
        let error = invoke_params(i64_param.clone(), args).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        assert_eq!(error.function(), 0);
    }
    for ty in [AbiType::I128, AbiType::F128] {
        let error =
            invoke_params(vec![AbiParam::normal(ty)], &[0]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        assert_eq!(error.function(), 0);
    }
    let special = AbiParam::new(
        AbiType::I64,
        polyasm_format::pulley::AbiExtension::None,
        AbiPurpose::VmContext,
        0,
    );
    assert_eq!(
        invoke_params(vec![special], &[0]).unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
}

#[test]
fn entry_signature_enforces_each_register_bank_limit() {
    let integer = AbiParam::normal(AbiType::I64);
    let float = AbiParam::normal(AbiType::F64);

    assert!(
        invoke_params(
            vec![integer; INTEGER_ARGUMENT_REGISTERS],
            &[0; INTEGER_ARGUMENT_REGISTERS],
        )
        .is_ok()
    );
    assert_eq!(
        invoke_params(
            vec![integer; INTEGER_ARGUMENT_REGISTERS + 1],
            &[0; INTEGER_ARGUMENT_REGISTERS + 1],
        )
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidArgument
    );
    assert!(
        invoke_params(
            vec![float; FLOAT_ARGUMENT_REGISTERS],
            &[0; FLOAT_ARGUMENT_REGISTERS],
        )
        .is_ok()
    );
    assert_eq!(
        invoke_params(
            vec![float; FLOAT_ARGUMENT_REGISTERS + 1],
            &[0; FLOAT_ARGUMENT_REGISTERS + 1],
        )
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidArgument
    );
}

#[test]
fn executes_the_complete_packed_u6_range_without_register_access() {
    let program = program(&[68, 1, 1, 111, 32, 252, 1]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    assert_eq!(
        invoke(&program, &mut memory, &mut host, 0, &[], Limits::default(),)
            .unwrap(),
        1 << 63
    );
}

#[test]
fn fuel_and_trap_fail_closed() {
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;
    assert_eq!(
        invoke(
            &program(&[0, 1]),
            &mut memory,
            &mut host,
            0,
            &[],
            Limits {
                call_depth: 1,
                fuel: 1
            },
        )
        .unwrap_err()
        .kind(),
        ErrorKind::FuelExhausted
    );
    assert_eq!(
        invoke(
            &program(&[220, 0, 0]),
            &mut memory,
            &mut host,
            0,
            &[],
            Limits::default(),
        )
        .unwrap_err()
        .kind(),
        ErrorKind::Trap
    );
}

#[test]
fn float_constants_use_the_float_result_register() {
    let bits = 3.75_f32.to_bits();
    let mut code = vec![220, 48, 0, 0];
    code.extend_from_slice(&bits.to_le_bytes());
    code.extend_from_slice(&[68, 0, 42, 1]);
    let program =
        program_returning(&code, vec![AbiParam::normal(AbiType::F32)]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    assert_eq!(
        invoke(&program, &mut memory, &mut host, 0, &[], Limits::default(),)
            .unwrap(),
        u64::from(bits)
    );
}

#[test]
fn fconst64_returns_its_exact_bit_pattern() {
    let bits = (-9.5_f64).to_bits();
    let mut code = vec![220, 49, 0, 0];
    code.extend_from_slice(&bits.to_le_bytes());
    code.push(1);
    let program =
        program_returning(&code, vec![AbiParam::normal(AbiType::F64)]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    assert_eq!(
        invoke(&program, &mut memory, &mut host, 0, &[], Limits::default(),)
            .unwrap(),
        bits
    );
}

#[test]
fn float_o32_round_trip_preserves_bits_endianness_and_register_banks() {
    let bits = (-9.5_f64).to_bits();
    let upper = 0xfeed_beef_0000_0000_u64;
    let mut code = vec![71, 1];
    code.extend_from_slice(&24_u64.to_le_bytes());
    code.extend_from_slice(&[71, 0]);
    code.extend_from_slice(&upper.to_le_bytes());
    code.extend_from_slice(&[220, 49, 0, 2]);
    code.extend_from_slice(&bits.to_le_bytes());
    code.extend_from_slice(&[220, 27, 0, 1]);
    code.extend_from_slice(&(-8_i32).to_le_bytes());
    code.extend_from_slice(&[2, 220, 25, 0, 3, 1]);
    code.extend_from_slice(&(-8_i32).to_le_bytes());
    code.extend_from_slice(&[220, 44, 0, 0, 3, 1]);
    let program =
        program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    assert_eq!(
        invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
            .unwrap(),
        upper | u64::from(bits as u32),
    );
    assert_eq!(&memory.linear().as_slice()[16..24], &bits.to_le_bytes());
}

#[test]
fn float_o32_store_obeys_bounds_and_read_only_permissions() {
    let mut code = vec![71, 1];
    code.extend_from_slice(&8_u64.to_le_bytes());
    code.extend_from_slice(&[220, 49, 0, 0]);
    code.extend_from_slice(&1_u64.to_le_bytes());
    code.extend_from_slice(&[220, 27, 0, 1]);
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[0, 1]);
    let read_only_program = program(&code);
    let read_only = 8..16;
    let mut memory = Memory::new(
        [0_u8; PAGE_SIZE],
        1,
        &[0; 16],
        core::slice::from_ref(&read_only),
    )
    .unwrap();
    let mut host = UnsupportedPortableHost;

    assert_eq!(
        invoke(
            &read_only_program,
            &mut memory,
            &mut host,
            0,
            &[],
            Limits::default(),
        )
        .unwrap_err()
        .kind(),
        ErrorKind::MemoryReadOnly,
    );

    let address = (PAGE_SIZE - 4) as u64;
    code[2..10].copy_from_slice(&address.to_le_bytes());
    let out_of_bounds_program = program(&code);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    assert_eq!(
        invoke(
            &out_of_bounds_program,
            &mut memory,
            &mut host,
            0,
            &[],
            Limits::default(),
        )
        .unwrap_err()
        .kind(),
        ErrorKind::MemoryOutOfBounds,
    );
}

#[test]
fn wide_integer_extensions_preserve_aliases_and_signedness() {
    let add_operands = [1, 0, 0, 1, 2, 3];
    let add_constants = [(0, u64::MAX), (1, 5), (2, 2), (3, 7)];
    assert_eq!(
        (
            run_wide_integer(306, &add_operands, &add_constants, 1),
            run_wide_integer(306, &add_operands, &add_constants, 0),
        ),
        (1, 13),
    );

    let sub_operands = [1, 0, 0, 1, 2, 3];
    let sub_constants = [(0, 1), (1, 5), (2, 2), (3, 2)];
    assert_eq!(
        (
            run_wide_integer(307, &sub_operands, &sub_constants, 1),
            run_wide_integer(307, &sub_operands, &sub_constants, 0),
        ),
        (u64::MAX, 2),
    );

    let multiply_operands = [1, 0, 1, 2];
    let signed_constants = [(1, (-2_i64) as u64), (2, 3)];
    assert_eq!(
        (
            run_wide_integer(308, &multiply_operands, &signed_constants, 1,),
            run_wide_integer(308, &multiply_operands, &signed_constants, 0,),
        ),
        ((-6_i64) as u64, u64::MAX),
    );

    let unsigned_constants = [(1, u64::MAX), (2, 2)];
    assert_eq!(
        (
            run_wide_integer(309, &multiply_operands, &unsigned_constants, 1,),
            run_wide_integer(309, &multiply_operands, &unsigned_constants, 0,),
        ),
        (u64::MAX - 1, 1),
    );
}
