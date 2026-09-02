use alloc::{vec, vec::Vec};
use core::mem;

use polyasm_format::executable::{
    AbiParam, AtomicOperation, AtomicSpelling, ByteOrder,
    Extension as AbiExtension, InstructionRecord, InstructionStream, Opcode,
    Purpose as AbiPurpose, ScalarType as AbiType,
};

use ::polyasm::PAGE_SIZE;
use ::polytime_portable::portable::{
    decode, hostcall::UnsupportedPortableHost, link::RawFunction,
    memory::PortableGuestMemory,
};

use super::*;

/// The eight guest bytes every swept atomic accesses, the guard bytes on
/// each side of them that no atomic in the table may touch, and the seed the
/// sweep starts from, whose two byte-order readings differ at every width.
const ATOMIC_ADDRESS: usize = 16;
const ATOMIC_GUARD: u8 = 0xa5;
const ATOMIC_SEED: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x7e];
const ATOMIC_WINDOW: usize = 32;

/// The displacement the sweep folds into every address, so the base register
/// never names the accessed address by itself.
const ATOMIC_DISPLACEMENT: i32 = -8;

/// The two operands the sweep runs every atomic with. The first orders
/// strictly between the two byte orders' readings of the seed, so a minimum
/// and a maximum resolve to opposite sides in the two orders and cannot
/// leave the same bytes behind; the second has its sign bit set at every
/// width, so the signed and the unsigned orderings disagree on it.
const ATOMIC_BETWEEN: u64 = 0x4040_4040_2020_1bbb;
const ATOMIC_NEGATIVE: u64 = 0x8081_8283_8485_8687;

/// The registers one swept atomic names. The destination is the result
/// register, which is also the register an operation that names no
/// destination must leave in that slot, so a store that wrote a destination
/// would be caught rather than hidden.
const ATOMIC_BASE_REGISTER: u8 = 1;
const ATOMIC_DESTINATION_REGISTER: u8 = 0;
const ATOMIC_SOURCE_REGISTER: u8 = 2;

#[derive(Copy, Clone)]
struct AtomicAccess {
    operation: AtomicOperation,
    spelling: AtomicSpelling,
    destination: u8,
    base: u8,
    offset: i32,
    source: u8,
}

impl AtomicAccess {
    const fn new(
        operation: AtomicOperation,
        spelling: AtomicSpelling,
        destination: u8,
        base: u8,
        offset: i32,
        source: u8,
    ) -> Self {
        Self {
            operation,
            spelling,
            destination,
            base,
            offset,
            source,
        }
    }

    const fn operation(self) -> AtomicOperation {
        self.operation
    }
    const fn spelling(self) -> AtomicSpelling {
        self.spelling
    }
    const fn destination(self) -> u8 {
        self.destination
    }
    const fn base(self) -> u8 {
        self.base
    }
    const fn offset(self) -> i32 {
        self.offset
    }
    const fn source(self) -> u8 {
        self.source
    }
}

#[derive(Copy, Clone)]
enum AtomicInstruction {
    Access(AtomicAccess),
    Fence,
}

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
    let records = executable_records(code);
    let stream = InstructionStream::new(&records).unwrap();
    decode::decode(&[RawFunction {
        code: stream.bytes().to_vec(),
        code_size: stream.code_size(),
        memory_helper: None,
        name: ::alloc::string::String::new(),
        params,
        record: 0,
        returns,
        start: 0,
    }])
    .unwrap()
}

fn executable_records(code: &[u8]) -> Vec<InstructionRecord> {
    let mut cursor = 0;
    let mut records = Vec::new();
    while cursor < code.len() {
        let byte = code[cursor];
        let (opcode, prefix) = if byte == 220 {
            let encoded = u16::from_le_bytes(
                code[cursor + 1..cursor + 3].try_into().unwrap(),
            );
            let tag = if encoded < 310 {
                Opcode::Trap.tag() + encoded
            } else {
                Opcode::AtomicLoadI8.tag() + (encoded - 323)
            };
            (Opcode::from_tag(tag).unwrap(), 3)
        } else {
            (
                Opcode::from_tag(Opcode::Nop.tag() + u16::from(byte)).unwrap(),
                1,
            )
        };
        let tail = &code[cursor + prefix..];
        let (record, operands) = (0..=tail.len())
            .find_map(|len| {
                InstructionRecord::new(
                    opcode,
                    u16::try_from(prefix + len).ok()?,
                    prefix as u16,
                    tail[..len].to_vec(),
                )
                .ok()
                .map(|record| (record, len))
            })
            .unwrap();
        records.push(record);
        cursor += prefix + operands;
    }
    records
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
    let program =
        program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
    invoke(&program, &mut memory, &mut host, 0, &[], Limits::default()).unwrap()
}

fn run_unsigned_immediate_branch(
    opcode: Opcode,
    value: u64,
    immediate: u32,
    narrow: bool,
) -> bool {
    let mut code = vec![71, 1];
    code.extend_from_slice(&value.to_le_bytes());
    code.push(u8::try_from(opcode.tag() - Opcode::Nop.tag()).unwrap());
    code.push(1);
    if narrow {
        code.push(u8::try_from(immediate).unwrap());
    } else {
        code.extend_from_slice(&immediate.to_le_bytes());
    }
    let branch_bytes = if narrow { 7_i32 } else { 10_i32 };
    code.extend_from_slice(&(branch_bytes + 3).to_le_bytes());
    code.extend_from_slice(&[66, 0, 1, 67, 0, 1]);

    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;
    let program =
        program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
    invoke(&program, &mut memory, &mut host, 0, &[], Limits::default()).unwrap()
        != 0
}

fn invoke_params(params: Vec<AbiParam>, args: &[u64]) -> Result<u64> {
    let program = program_with_signature(&[1], params, Vec::new());
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;
    invoke(&program, &mut memory, &mut host, 0, args, Limits::default())
}

#[test]
fn executes_predecoded_integer_program() {
    let program = program_returning(
        &[68, 0, 40, 68, 1, 2, 75, 0, 0x84, 1],
        vec![AbiParam::normal(AbiType::I64)],
    );
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    assert_eq!(
        invoke(
            &program,
            &mut memory,
            &mut host,
            0,
            &[],
            Limits::metered(8, 16),
        )
        .unwrap(),
        42
    );
}

#[test]
fn unsigned_immediate_branches_follow_opcode_relation_order() {
    let cases = [
        (
            [
                Opcode::BrIfXult32U8,
                Opcode::BrIfXulteq32U8,
                Opcode::BrIfXugt32U8,
                Opcode::BrIfXugteq32U8,
            ],
            0x80,
            true,
            [0x7f, 0x80, 0x81],
        ),
        (
            [
                Opcode::BrIfXult32U32,
                Opcode::BrIfXulteq32U32,
                Opcode::BrIfXugt32U32,
                Opcode::BrIfXugteq32U32,
            ],
            0x8000_0000,
            false,
            [0x7fff_ffff, 0x8000_0000, 0x8000_0001],
        ),
        (
            [
                Opcode::BrIfXult64U8,
                Opcode::BrIfXulteq64U8,
                Opcode::BrIfXugt64U8,
                Opcode::BrIfXugteq64U8,
            ],
            0x80,
            true,
            [0x7f, 0x80, 0x1_0000_0000],
        ),
        (
            [
                Opcode::BrIfXult64U32,
                Opcode::BrIfXulteq64U32,
                Opcode::BrIfXugt64U32,
                Opcode::BrIfXugteq64U32,
            ],
            u32::MAX,
            false,
            [u64::from(u32::MAX - 1), u64::from(u32::MAX), 1 << 32],
        ),
    ];
    let expected = [
        [true, false, false],
        [true, true, false],
        [false, false, true],
        [false, true, true],
    ];
    let mut checks = 0;
    for (opcodes, immediate, narrow, values) in cases {
        for (relation, opcode) in opcodes.into_iter().enumerate() {
            for (ordering, value) in values.into_iter().enumerate() {
                assert_eq!(
                    run_unsigned_immediate_branch(
                        opcode, value, immediate, narrow,
                    ),
                    expected[relation][ordering],
                    "{opcode:?} over {value:#x} and {immediate:#x}",
                );
                checks += 1;
            }
        }
    }
    assert_eq!(checks, 48);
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
        AbiExtension::None,
        AbiPurpose::VmContext,
        0,
    );
    assert_eq!(
        invoke_params(vec![special], &[0]).unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
}

#[test]
fn entry_results_are_canonical_at_the_public_boundary() {
    let dirty = 0xfeed_beef_dead_cafe_u64;
    for (ty, expected) in [
        (AbiType::I8, dirty as u8 as u64),
        (AbiType::I16, dirty as u16 as u64),
        (AbiType::I32, dirty as u32 as u64),
        (AbiType::I64, dirty),
    ] {
        let mut code = vec![71, 0];
        code.extend_from_slice(&dirty.to_le_bytes());
        code.push(1);
        let program = program_returning(&code, vec![AbiParam::normal(ty)]);
        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;
        assert_eq!(
            invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
                .unwrap(),
            expected,
        );
    }

    for (ty, expected) in [
        (AbiType::F16, dirty as u16 as u64),
        (AbiType::F32, dirty as u32 as u64),
        (AbiType::F64, dirty),
    ] {
        let mut code = vec![220, 49, 0, 0];
        code.extend_from_slice(&dirty.to_le_bytes());
        code.push(1);
        let program = program_returning(&code, vec![AbiParam::normal(ty)]);
        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;
        assert_eq!(
            invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
                .unwrap(),
            expected,
        );
    }

    let mut code = vec![71, 0];
    code.extend_from_slice(&dirty.to_le_bytes());
    code.push(1);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;
    assert_eq!(
        invoke(
            &program(&code),
            &mut memory,
            &mut host,
            0,
            &[],
            Limits::default(),
        )
        .unwrap(),
        0,
    );
}

#[test]
fn indirect_pc_uses_the_portable32_half_of_a_dirty_register() {
    let target = 12_u64;
    let mut code = vec![71, 1];
    code.extend_from_slice(&(0xfeed_beef_0000_0000 | target).to_le_bytes());
    code.extend_from_slice(&[9, 1, 1]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    assert_eq!(
        invoke(
            &program(&code),
            &mut memory,
            &mut host,
            0,
            &[],
            Limits::default(),
        )
        .unwrap(),
        0,
    );
}

#[derive(Default)]
struct RecordingHost {
    args: Vec<u64>,
    result: u64,
}

impl PortableHost for RecordingHost {
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        _memory: &mut dyn PortableGuestMemory,
        _function: u32,
        _pc: u32,
    ) -> Result<u64> {
        assert_eq!(id, Id::FilesystemMkdirRaw);
        self.args = args.to_vec();
        Ok(self.result)
    }

    fn supports(&self, id: Id) -> bool {
        id == Id::FilesystemMkdirRaw
    }
}

#[test]
fn host_call_canonicalizes_descriptor_widths_in_both_directions() {
    let values: [u64; 5] = [
        0xfeed_beef_1122_3344,
        0xfeed_beef_5566_7788,
        0x0123_4567_89ab_cdef,
        0xfeed_beef_99aa_bbcc,
        0xfeed_beef_0000_01ff,
    ];
    let mut code = Vec::new();
    for (register, value) in values.into_iter().enumerate() {
        code.extend_from_slice(&[71, register as u8]);
        code.extend_from_slice(&value.to_le_bytes());
    }
    code.extend_from_slice(&[220, 1, 0, Id::FilesystemMkdirRaw as u8, 1]);
    let program =
        program_returning(&code, vec![AbiParam::normal(AbiType::I32)]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = RecordingHost {
        args: Vec::new(),
        result: 0xfeed_beef_dead_cafe,
    };

    assert_eq!(
        invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
            .unwrap(),
        0xdead_cafe,
    );
    assert_eq!(
        host.args,
        [
            0x1122_3344,
            0x5566_7788,
            0x0123_4567_89ab_cdef,
            0x99aa_bbcc,
            0xff,
        ],
    );
    assert_eq!(
        ::polytime_portable::portable::abi::canonical_argument(AbiType::I16, u64::MAX),
        u16::MAX as u64,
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
    let program = program_returning(
        &[68, 1, 1, 111, 32, 252, 1],
        vec![AbiParam::normal(AbiType::I64)],
    );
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
            Limits::metered(1, 1),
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
fn bitcasts_carry_every_bit_between_the_integer_and_float_banks() {
    // A bitcast is the only instruction that reads one register bank and
    // writes the other, so a round trip through both directions at both
    // widths is what proves neither bank borrows a bit from the other.
    for bits in [u64::from(3.75_f32.to_bits()), (-9.5_f64).to_bits()] {
        let narrow = bits <= u64::from(u32::MAX);
        let mut code = vec![71, 0];
        code.extend_from_slice(&bits.to_le_bytes());
        code.extend_from_slice(&[220, if narrow { 46 } else { 47 }, 0, 1, 0]);
        code.extend_from_slice(&[220, if narrow { 44 } else { 45 }, 0, 0, 1]);
        code.push(1);
        let program =
            program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;

        assert_eq!(
            invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
                .unwrap(),
            bits,
        );
    }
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
        ::core::slice::from_ref(&read_only),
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
fn atomic_access_round_trip_names_each_explicit_byte_order() {
    let value = 0x0123_4567_89ab_cdef_u64;
    let mut code = vec![71, 1];
    code.extend_from_slice(&16_u64.to_le_bytes());
    code.extend_from_slice(&[71, 0]);
    code.extend_from_slice(&value.to_le_bytes());
    code.extend_from_slice(&[220, 79, 1, 1]);
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[0, 220, 73, 1, 2, 1]);
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[65, 0, 2, 1]);
    let program =
        program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    // The little-endian store and the big-endian load name opposite orders,
    // so the value returns byte-reversed while the bytes left behind are the
    // little-endian encoding the store named.
    assert_eq!(
        invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
            .unwrap(),
        value.swap_bytes(),
    );
    assert_eq!(&memory.linear().as_slice()[16..24], &value.to_le_bytes());
}

#[test]
fn atomic_o32_zero_extends_its_portable32_base() {
    let access = AtomicAccess::new(
        AtomicOperation::Load,
        AtomicSpelling::I64Little,
        ATOMIC_DESTINATION_REGISTER,
        ATOMIC_BASE_REGISTER,
        0,
        0,
    );
    let dirty = 0xfeed_beef_0000_0000 | ATOMIC_ADDRESS as u64;
    let mut code = vec![71, ATOMIC_BASE_REGISTER];
    code.extend_from_slice(&dirty.to_le_bytes());
    code.extend_from_slice(
        &encode_atomic(AtomicInstruction::Access(access)).unwrap(),
    );
    code.push(1);
    let program =
        program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
    let mut memory =
        Memory::new([0_u8; PAGE_SIZE], 1, &atomic_window(), &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    assert_eq!(
        invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
            .unwrap(),
        u64::from_le_bytes(ATOMIC_SEED),
    );
}

#[test]
fn atomic_access_rejects_misaligned_out_of_bounds_and_read_only_addresses() {
    let mut store = vec![71, 1];
    store.extend_from_slice(&4_u64.to_le_bytes());
    store.extend_from_slice(&[220, 79, 1, 1]);
    store.extend_from_slice(&0_i32.to_le_bytes());
    store.extend_from_slice(&[0, 1]);
    let mut host = UnsupportedPortableHost;
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();

    // An address that straddles its own width is refused exactly as one past
    // the end of the reachable memory is.
    for address in [4_u64, (PAGE_SIZE - 4) as u64] {
        store[2..10].copy_from_slice(&address.to_le_bytes());
        assert_eq!(
            invoke(
                &program(&store),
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

    let read_only = 8..16;
    let mut memory = Memory::new(
        [0_u8; PAGE_SIZE],
        1,
        &[0; 16],
        ::core::slice::from_ref(&read_only),
    )
    .unwrap();
    store[2..10].copy_from_slice(&8_u64.to_le_bytes());
    assert_eq!(
        invoke(
            &program(&store),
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

    // An atomic load carries the ordinary load's permission, so the same
    // read-only range stays readable.
    let mut load = vec![71, 1];
    load.extend_from_slice(&8_u64.to_le_bytes());
    load.extend_from_slice(&[220, 71, 1, 0, 1]);
    load.extend_from_slice(&0_i32.to_le_bytes());
    load.push(1);
    assert!(
        invoke(
            &program(&load),
            &mut memory,
            &mut host,
            0,
            &[],
            Limits::default(),
        )
        .is_ok()
    );
}

#[test]
fn atomic_read_modify_write_reports_the_value_it_observed() {
    let mut code = vec![71, 1];
    code.extend_from_slice(&16_u64.to_le_bytes());
    code.extend_from_slice(&[71, 0]);
    code.extend_from_slice(&10_u64.to_le_bytes());
    code.extend_from_slice(&[220, 79, 1, 1]);
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[0, 220, 165, 1, 71, 3]);
    code.extend_from_slice(&4_u64.to_le_bytes());
    code.extend_from_slice(&[220, 93, 1, 2, 1]);
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[3, 65, 0, 2, 1]);
    let program =
        program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    // The fence orders the accesses around it and touches none of them, and
    // the addition reports what it observed while leaving the sum behind.
    assert_eq!(
        invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
            .unwrap(),
        10,
    );
    assert_eq!(&memory.linear().as_slice()[16..24], &14_u64.to_le_bytes());
}

#[test]
fn atomic_compare_and_swap_replaces_only_the_value_it_expected() {
    let mut code = vec![71, 1];
    code.extend_from_slice(&16_u64.to_le_bytes());
    code.extend_from_slice(&[71, 0]);
    code.extend_from_slice(&10_u64.to_le_bytes());
    code.extend_from_slice(&[220, 79, 1, 1]);
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[0, 71, 2]);
    code.extend_from_slice(&10_u64.to_le_bytes());
    code.extend_from_slice(&[71, 3]);
    code.extend_from_slice(&99_u64.to_le_bytes());
    code.extend_from_slice(&[220, 86, 1, 2, 1]);
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[3, 65, 0, 2, 1]);

    // A compare-and-swap reports the value it observed either way, and only
    // the expectation that held leaves its replacement behind.
    for (expected, stored) in [(10_u64, 99_u64), (11, 10)] {
        code[31..39].copy_from_slice(&expected.to_le_bytes());
        let program =
            program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;

        assert_eq!(
            invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
                .unwrap(),
            10,
        );
        assert_eq!(&memory.linear().as_slice()[16..24], &stored.to_le_bytes());
    }
}

/// Reads one stored value back in the byte order its opcode named.
fn atomic_read(bytes: &[u8], big: bool) -> u64 {
    let mut value = [0; mem::size_of::<u64>()];
    if big {
        value[mem::size_of::<u64>() - bytes.len()..].copy_from_slice(bytes);
        return u64::from_be_bytes(value);
    }
    value[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(value)
}

/// Writes one value into its slot in the byte order its opcode named,
/// keeping the low bytes the accessed width holds.
fn atomic_write(slot: &mut [u8], value: u64, big: bool) {
    let len = slot.len();
    if big {
        let bytes = value.to_be_bytes();
        slot.copy_from_slice(&bytes[mem::size_of::<u64>() - len..]);
        return;
    }
    slot.copy_from_slice(&value.to_le_bytes()[..len]);
}

/// Truncates one value to the accessed width, as a register bank wider than
/// the access it feeds does.
const fn atomic_mask(value: u64, len: usize) -> u64 {
    if len == mem::size_of::<u64>() {
        return value;
    }
    value & ((1 << (len * 8)) - 1)
}

/// Sign-extends one stored value from the accessed width, which only the
/// signed minimum and the signed maximum observe.
const fn atomic_signed(value: u64, len: usize) -> i64 {
    let shift = (mem::size_of::<u64>() - len) * 8;
    ((value << shift) as i64) >> shift
}

/// The guest memory every swept atomic starts from.
fn atomic_window() -> [u8; ATOMIC_WINDOW] {
    let mut window = [ATOMIC_GUARD; ATOMIC_WINDOW];
    let slot = ATOMIC_ADDRESS..ATOMIC_ADDRESS + ATOMIC_SEED.len();
    window[slot].copy_from_slice(&ATOMIC_SEED);
    window
}

fn encode_atomic(instruction: AtomicInstruction) -> Option<Vec<u8>> {
    let (opcode, access) = match instruction {
        AtomicInstruction::Fence => (421, None),
        AtomicInstruction::Access(access) => {
            let operation = access.operation() as u16;
            let spelling = access.spelling() as u16;
            (323 + operation * 7 + spelling, Some(access))
        }
    };
    let mut bytes = vec![220];
    bytes.extend_from_slice(&opcode.to_le_bytes());
    if let Some(access) = access {
        if access.operation().names_destination() {
            bytes.push(access.destination());
        }
        bytes.push(access.base());
        bytes.extend_from_slice(&access.offset().to_le_bytes());
        if access.operation().names_source() {
            bytes.push(access.source());
        }
    }
    Some(bytes)
}

/// Runs one atomic `polyasm-format` encoded over `atomic_window`, and
/// reports the bytes it left behind and the value its destination register
/// carried away.
fn run_atomic(
    instruction: AtomicInstruction,
    preload: u64,
    operand: u64,
) -> ([u8; ATOMIC_WINDOW], u64) {
    let base = ATOMIC_ADDRESS as i64 - i64::from(ATOMIC_DISPLACEMENT);
    let mut code = vec![71, ATOMIC_DESTINATION_REGISTER];
    code.extend_from_slice(&preload.to_le_bytes());
    code.extend_from_slice(&[71, ATOMIC_BASE_REGISTER]);
    code.extend_from_slice(&(base as u64).to_le_bytes());
    code.extend_from_slice(&[71, ATOMIC_SOURCE_REGISTER]);
    code.extend_from_slice(&operand.to_le_bytes());
    code.extend_from_slice(&encode_atomic(instruction).unwrap());
    code.push(1);
    let program =
        program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
    let mut memory =
        Memory::new([0_u8; PAGE_SIZE], 1, &atomic_window(), &[]).unwrap();
    let mut host = UnsupportedPortableHost;

    let returned =
        invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
            .unwrap();
    let watched = &memory.linear().as_slice()[..ATOMIC_WINDOW];
    (watched.try_into().unwrap(), returned)
}

/// The bytes one atomic must leave behind and the value it must carry away,
/// derived from the operation, the accessed width and the byte order alone.
fn expect_atomic(
    access: AtomicAccess,
    preload: u64,
    operand: u64,
) -> ([u8; ATOMIC_WINDOW], u64) {
    let big = access.spelling().byte_order() == Some(ByteOrder::Big);
    let len = access.spelling().bytes();
    let mut window = atomic_window();
    let slot = ATOMIC_ADDRESS..ATOMIC_ADDRESS + len;
    let previous = atomic_read(&window[slot.clone()], big);
    let expected = atomic_mask(preload, len);
    let operand = atomic_mask(operand, len);
    let stored = match access.operation() {
        AtomicOperation::Add => Some(previous.wrapping_add(operand)),
        AtomicOperation::And => Some(previous & operand),
        AtomicOperation::CompareAndSwap if previous != expected => None,
        AtomicOperation::CompareAndSwap | AtomicOperation::Exchange => {
            Some(operand)
        }
        AtomicOperation::Load => None,
        AtomicOperation::Nand => Some(!(previous & operand)),
        AtomicOperation::Or => Some(previous | operand),
        AtomicOperation::SignedMax => {
            let previous = atomic_signed(previous, len);
            Some(previous.max(atomic_signed(operand, len)) as u64)
        }
        AtomicOperation::SignedMin => {
            let previous = atomic_signed(previous, len);
            Some(previous.min(atomic_signed(operand, len)) as u64)
        }
        AtomicOperation::Store => Some(operand),
        AtomicOperation::Sub => Some(previous.wrapping_sub(operand)),
        AtomicOperation::UnsignedMax => Some(previous.max(operand)),
        AtomicOperation::UnsignedMin => Some(previous.min(operand)),
        AtomicOperation::Xor => Some(previous ^ operand),
    };
    if let Some(stored) = stored {
        atomic_write(&mut window[slot], stored, big);
    }
    // Only a store names no destination, so only a store leaves the register
    // in that slot exactly as it found it.
    match access.operation() {
        AtomicOperation::Store => (window, preload),
        _ => (window, previous),
    }
}

/// Runs one atomic access and holds it to its own expectation, reporting
/// what the machine actually did.
fn checked_atomic(
    access: AtomicAccess,
    preload: u64,
    operand: u64,
) -> ([u8; ATOMIC_WINDOW], u64) {
    let executed =
        run_atomic(AtomicInstruction::Access(access), preload, operand);

    assert_eq!(executed, expect_atomic(access, preload, operand));
    executed
}

#[test]
fn atomic_table_executes_every_opcode_the_emitter_can_encode() {
    let mut accesses = 0;
    let mut sibling = None;
    for tag in Opcode::AtomicLoadI8.tag()..=Opcode::AtomicFence.tag() {
        let opcode = Opcode::from_tag(tag).unwrap();
        let Some(operation) = AtomicOperation::from_opcode(opcode) else {
            // The fence names no memory and no register, so it must leave
            // the watched bytes and the destination register as it found
            // them.
            let instruction = AtomicInstruction::Fence;
            assert_eq!(
                run_atomic(instruction, ATOMIC_BETWEEN, ATOMIC_NEGATIVE),
                (atomic_window(), ATOMIC_BETWEEN),
            );
            continue;
        };
        let spelling = AtomicSpelling::from_opcode(opcode).unwrap();
        let access = AtomicAccess::new(
            operation,
            spelling,
            ATOMIC_DESTINATION_REGISTER,
            ATOMIC_BASE_REGISTER,
            ATOMIC_DISPLACEMENT,
            u8::from(operation.names_source()) * ATOMIC_SOURCE_REGISTER,
        );
        let big = spelling.byte_order() == Some(ByteOrder::Big);
        let previous = atomic_read(&ATOMIC_SEED[..spelling.bytes()], big);
        // One run holds its expectation and orders between the two byte
        // orders' readings of the seed, the other misses its expectation and
        // carries a negative operand, so the two together part a
        // compare-and-swap that replaced from one that did not, and the
        // signed orderings from the unsigned ones.
        let executed =
            [(previous, ATOMIC_BETWEEN), (previous ^ 1, ATOMIC_NEGATIVE)].map(
                |(preload, operand)| checked_atomic(access, preload, operand),
            );
        accesses += 1;

        match spelling.byte_order() {
            // A one-byte access has no byte order and so no sibling.
            None => {}
            Some(ByteOrder::Little) => sibling = Some(executed),
            Some(ByteOrder::Big) => {
                // The two byte orders of one width must never be mistakable
                // for each other, in either run.
                let little = sibling.take().unwrap();
                assert_ne!(little[0], executed[0]);
                assert_ne!(little[1], executed[1]);
                // Every operation but the load stores its result, so the two
                // orders leave different bytes behind; the load stores
                // nothing and carries a different value away instead. A stale
                // width or byte-order mapping erases exactly this.
                if operation == AtomicOperation::Load {
                    assert_ne!(little[0].1, executed[0].1);
                } else {
                    assert_ne!(little[0].0, executed[0].0);
                }
            }
        }
    }

    // The table is fourteen operations in seven spellings and the one fence
    // after them, and every little-endian access met the big-endian access
    // of its own width.
    assert_eq!(accesses, 98);
    assert!(sibling.is_none());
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

/// The upper half every single-precision operand carries, so an `f32`
/// instruction that read or wrote a slot's wrong half would answer wrongly.
const FLOAT_UPPER: u64 = 0xfeed_beef_0000_0000;

/// Runs one extended float instruction over prepared float-bank constants and
/// answers the bits the named float register holds afterwards.
///
/// The result leaves the float bank through the bitcast of its own width, so
/// a single-precision answer is read out of the half it must occupy.
fn run_float(
    constants: &[(u8, u64)],
    opcode: u16,
    operands: &[u8],
    bitcast: u16,
    result: u8,
) -> Result<u64> {
    let mut code = Vec::new();
    for (register, bits) in constants {
        code.extend_from_slice(&[220, 49, 0, *register]);
        code.extend_from_slice(&bits.to_le_bytes());
    }
    code.push(220);
    code.extend_from_slice(&opcode.to_le_bytes());
    code.extend_from_slice(operands);
    code.push(220);
    code.extend_from_slice(&bitcast.to_le_bytes());
    code.extend_from_slice(&[0, result, 1]);
    let program =
        program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;
    invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
}

/// Runs one binary float instruction over two single-precision operands.
fn run_binary32(opcode: u16, first: f32, second: f32) -> f32 {
    let constants = [
        (0, FLOAT_UPPER | u64::from(second.to_bits())),
        (1, FLOAT_UPPER | u64::from(first.to_bits())),
    ];
    let bits =
        run_float(&constants, opcode, &32_u16.to_le_bytes(), 44, 0).unwrap();
    f32::from_bits(bits as u32)
}

/// Runs one binary float instruction over two double-precision operands.
fn run_binary64(opcode: u16, first: f64, second: f64) -> f64 {
    let constants = [(0, second.to_bits()), (1, first.to_bits())];
    let bits =
        run_float(&constants, opcode, &32_u16.to_le_bytes(), 45, 0).unwrap();
    f64::from_bits(bits)
}

/// Runs one unary float instruction over one single-precision operand.
fn run_unary32(opcode: u16, value: f32) -> f32 {
    let constants = [(1, FLOAT_UPPER | u64::from(value.to_bits()))];
    let bits = run_float(&constants, opcode, &[0, 1], 44, 0).unwrap();
    f32::from_bits(bits as u32)
}

/// Runs one unary float instruction over one double-precision operand.
fn run_unary64(opcode: u16, value: f64) -> f64 {
    let constants = [(1, value.to_bits())];
    let bits = run_float(&constants, opcode, &[0, 1], 45, 0).unwrap();
    f64::from_bits(bits)
}

#[test]
fn float_arithmetic_runs_each_width_in_its_own_half_of_the_bank() {
    // Every operand carries a nonzero upper half, so a single-precision
    // instruction reading or writing the wrong half of a slot is caught.
    let (a32, b32) = (7.5_f32, -2.25_f32);
    let (a64, b64) = (7.5_f64, -2.25_f64);

    assert_eq!(
        [
            run_binary32(88, a32, b32),
            run_binary32(89, a32, b32),
            run_binary32(91, a32, b32),
            run_binary32(93, a32, b32),
            run_binary32(86, a32, b32),
        ],
        [
            a32 + b32,
            a32 - b32,
            a32 * b32,
            a32 / b32,
            a32.copysign(b32)
        ],
    );
    assert_eq!(
        [
            run_binary64(113, a64, b64),
            run_binary64(114, a64, b64),
            run_binary64(115, a64, b64),
            run_binary64(116, a64, b64),
            run_binary64(87, a64, b64),
        ],
        [
            a64 + b64,
            a64 - b64,
            a64 * b64,
            a64 / b64,
            a64.copysign(b64)
        ],
    );
    assert_eq!(run_unary32(110, a32), -a32);
    assert_eq!(run_unary32(112, b32), b32.abs());
    assert_eq!(run_unary64(127, a64), -a64);
    assert_eq!(run_unary64(128, b64), b64.abs());
}

#[test]
fn float_extrema_are_ieee_2019_over_nan_and_signed_zero() {
    // `maximum` and `minimum` differ from `max` and `min` exactly here: a NaN
    // operand answers a NaN, and the two zeroes are ordered.
    assert!(run_binary32(95, f32::NAN, 1.0).is_nan());
    assert!(run_binary32(96, 1.0, f32::NAN).is_nan());
    assert!(run_binary64(118, f64::NAN, 1.0).is_nan());
    assert!(run_binary64(119, 1.0, f64::NAN).is_nan());

    assert_eq!(run_binary32(95, 0.0, -0.0).to_bits(), 0.0_f32.to_bits());
    assert_eq!(run_binary32(95, -0.0, 0.0).to_bits(), 0.0_f32.to_bits());
    assert_eq!(run_binary32(96, 0.0, -0.0).to_bits(), (-0.0_f32).to_bits());
    assert_eq!(run_binary32(96, -0.0, 0.0).to_bits(), (-0.0_f32).to_bits());
    assert_eq!(run_binary64(118, -0.0, 0.0).to_bits(), 0.0_f64.to_bits());
    assert_eq!(run_binary64(119, 0.0, -0.0).to_bits(), (-0.0_f64).to_bits());

    assert_eq!(run_binary32(95, 2.5, -4.0), 2.5);
    assert_eq!(run_binary32(96, 2.5, -4.0), -4.0);
    assert_eq!(run_binary64(118, 2.5, -4.0), 2.5);
    assert_eq!(run_binary64(119, 2.5, -4.0), -4.0);
}

#[test]
fn float_rounding_answers_one_canonical_nan_at_both_widths() {
    for (value, trunc, floor, ceil, nearest) in [
        (2.5_f32, 2.0_f32, 2.0_f32, 3.0_f32, 2.0_f32),
        (3.5, 3.0, 3.0, 4.0, 4.0),
        (-2.5, -2.0, -3.0, -2.0, -2.0),
    ] {
        assert_eq!(
            [
                run_unary32(97, value),
                run_unary32(100, value),
                run_unary32(103, value),
                run_unary32(106, value),
            ],
            [trunc, floor, ceil, nearest],
        );
        let wide = f64::from(value);
        assert_eq!(
            [
                run_unary64(120, wide),
                run_unary64(121, wide),
                run_unary64(122, wide),
                run_unary64(123, wide),
            ],
            [
                f64::from(trunc),
                f64::from(floor),
                f64::from(ceil),
                f64::from(nearest),
            ],
        );
    }

    // A rounded NaN is the one canonical NaN, never the operand's payload.
    let payload = f32::from_bits(f32::NAN.to_bits() | 0x0020_0000);
    for opcode in [97, 100, 103, 106] {
        assert_eq!(run_unary32(opcode, payload).to_bits(), f32::NAN.to_bits());
    }
    let payload = f64::from_bits(f64::NAN.to_bits() | 0x0004_0000_0000_0000);
    for opcode in [120, 121, 122, 123] {
        assert_eq!(run_unary64(opcode, payload).to_bits(), f64::NAN.to_bits());
    }

    assert_eq!(run_unary32(107, 6.25), 2.5);
    assert_eq!(run_unary64(126, 6.25), 2.5);
    assert!(run_unary32(107, -1.0).is_nan());
    assert!(run_unary64(126, -1.0).is_nan());
}

#[test]
fn float_comparisons_and_selects_cross_the_two_banks() {
    // A comparison writes the integer bank from two float operands, so the
    // four orderings are checked at both widths over one unordered operand.
    let cases = [
        (1.0_f32, 2.0_f32, [0_u8, 1, 1, 1]),
        (2.0, 2.0, [1, 0, 0, 1]),
        (3.0, 2.0, [0, 1, 0, 0]),
        (f32::NAN, 2.0, [0, 1, 0, 0]),
    ];
    for (first, second, expected) in cases {
        for (index, answer) in expected.into_iter().enumerate() {
            let narrow = [
                (1, FLOAT_UPPER | u64::from(first.to_bits())),
                (2, FLOAT_UPPER | u64::from(second.to_bits())),
            ];
            let opcode = 50 + index as u16;
            let mut code = Vec::new();
            for (register, bits) in narrow {
                code.extend_from_slice(&[220, 49, 0, register]);
                code.extend_from_slice(&bits.to_le_bytes());
            }
            code.extend_from_slice(&[220]);
            code.extend_from_slice(&opcode.to_le_bytes());
            code.extend_from_slice(&[0, 1, 2, 1]);
            let program =
                program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
            let mut memory =
                Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
            let mut host = UnsupportedPortableHost;
            assert_eq!(
                invoke(
                    &program,
                    &mut memory,
                    &mut host,
                    0,
                    &[],
                    Limits::default(),
                )
                .unwrap(),
                u64::from(answer),
                "opcode {opcode} over {first} and {second}",
            );

            let wide = [
                (1, f64::from(first).to_bits()),
                (2, f64::from(second).to_bits()),
            ];
            let opcode = 54 + index as u16;
            let mut code = Vec::new();
            for (register, bits) in wide {
                code.extend_from_slice(&[220, 49, 0, register]);
                code.extend_from_slice(&bits.to_le_bytes());
            }
            code.extend_from_slice(&[220]);
            code.extend_from_slice(&opcode.to_le_bytes());
            code.extend_from_slice(&[0, 1, 2, 1]);
            let program =
                program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
            let mut memory =
                Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
            let mut host = UnsupportedPortableHost;
            assert_eq!(
                invoke(
                    &program,
                    &mut memory,
                    &mut host,
                    0,
                    &[],
                    Limits::default(),
                )
                .unwrap(),
                u64::from(answer),
                "opcode {opcode} over {first} and {second}",
            );
        }
    }

    // A select reads its condition from the integer bank and both answers
    // from the float bank, so a zero and a nonzero condition must differ.
    for (condition, chosen) in [(0_u8, -4.5_f64), (1, 2.5)] {
        let mut code = vec![68, 1, condition];
        for (register, value) in [(2_u8, 2.5_f64), (3, -4.5)] {
            code.extend_from_slice(&[220, 49, 0, register]);
            code.extend_from_slice(&value.to_bits().to_le_bytes());
        }
        code.extend_from_slice(&[220, 59, 0, 0, 1, 2, 3]);
        code.extend_from_slice(&[220, 45, 0, 0, 0, 1]);
        let program =
            program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;
        assert_eq!(
            invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
                .unwrap(),
            chosen.to_bits(),
        );
    }
}

#[test]
fn float_conversions_widen_narrow_and_reach_both_banks() {
    assert_eq!(
        f32::from_bits(
            run_float(&[(1, (-9.5_f64).to_bits())], 60, &[0, 1], 44, 0).unwrap()
                as u32
        ),
        -9.5_f32,
    );
    assert_eq!(
        f64::from_bits(
            run_float(
                &[(1, FLOAT_UPPER | u64::from(3.75_f32.to_bits()))],
                61,
                &[0, 1],
                45,
                0,
            )
            .unwrap()
        ),
        3.75_f64,
    );

    // The eight integer-to-float opcodes differ only in signedness, source
    // width and result width, so one negative pattern separates all eight.
    let expected = [
        (62_u16, 44_u16, f64::from(-1.0_f32)),
        (63, 44, f64::from(4294967295.0_f32)),
        (64, 44, f64::from(-1.0_f32)),
        (65, 44, f64::from(18446744073709551615.0_f32)),
        (66, 45, -1.0_f64),
        (67, 45, 4294967295.0_f64),
        (68, 45, -1.0_f64),
        (69, 45, 18446744073709551615.0_f64),
    ];
    for (opcode, bitcast, answer) in expected {
        let mut code = vec![71, 1];
        code.extend_from_slice(&u64::MAX.to_le_bytes());
        code.push(220);
        code.extend_from_slice(&opcode.to_le_bytes());
        code.extend_from_slice(&[0, 1, 220]);
        code.extend_from_slice(&bitcast.to_le_bytes());
        code.extend_from_slice(&[0, 0, 1]);
        let program =
            program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;
        let bits =
            invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
                .unwrap();
        let produced = if bitcast == 44 {
            f64::from(f32::from_bits(bits as u32))
        } else {
            f64::from_bits(bits)
        };
        assert_eq!(produced, answer, "opcode {opcode}");
    }
}

#[test]
fn float_to_integer_traps_where_its_saturating_twin_answers_a_bound() {
    // The sixteen opcodes pair one trapping conversion with one saturating
    // one, so every pair is run over a NaN and over both overflowing sides.
    let cases = [
        (70_u16, f64::from(f32::NAN), 0_u64),
        (70, 3.0e9, i32::MAX as u32 as u64),
        (71, -1.0, 0),
        (71, 5.0e9, u64::from(u32::MAX)),
        (72, f64::NAN, 0),
        (72, -3.0e9, i32::MIN as u32 as u64),
        (73, -1.0, 0),
        (73, 5.0e9, u64::from(u32::MAX)),
        (74, f64::from(f32::NAN), 0),
        (74, 1.0e19, i64::MAX as u64),
        (75, -1.0, 0),
        (75, 2.0e19, u64::MAX),
        (76, f64::NAN, 0),
        (76, -1.0e19, i64::MIN as u64),
        (77, -1.0, 0),
        (77, 2.0e19, u64::MAX),
    ];
    for (opcode, value, saturated) in cases {
        let narrow_source = matches!(opcode, 70 | 71 | 74 | 75);
        let bits = if narrow_source {
            u64::from((value as f32).to_bits())
        } else {
            value.to_bits()
        };
        let mut trapping = vec![220, 49, 0, 1];
        trapping.extend_from_slice(&bits.to_le_bytes());
        trapping.push(220);
        trapping.extend_from_slice(&opcode.to_le_bytes());
        trapping.extend_from_slice(&[0, 1, 1]);
        let program =
            program_returning(&trapping, vec![AbiParam::normal(AbiType::I64)]);
        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;
        assert_eq!(
            invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
                .unwrap_err()
                .kind(),
            ErrorKind::NumericOverflow,
            "opcode {opcode} over {value}",
        );

        let mut saturating = vec![220, 49, 0, 1];
        saturating.extend_from_slice(&bits.to_le_bytes());
        saturating.push(220);
        saturating.extend_from_slice(&(opcode + 8).to_le_bytes());
        saturating.extend_from_slice(&[0, 1, 1]);
        let program = program_returning(
            &saturating,
            vec![AbiParam::normal(AbiType::I64)],
        );
        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        let mut host = UnsupportedPortableHost;
        assert_eq!(
            invoke(&program, &mut memory, &mut host, 0, &[], Limits::default())
                .unwrap(),
            saturated,
            "opcode {} over {value}",
            opcode + 8,
        );
    }

    // An in-range value converts identically through both twins.
    for opcode in [70_u16, 71, 72, 73, 74, 75, 76, 77] {
        let narrow_source = matches!(opcode, 70 | 71 | 74 | 75);
        let bits = if narrow_source {
            u64::from(6.75_f32.to_bits())
        } else {
            6.75_f64.to_bits()
        };
        for opcode in [opcode, opcode + 8] {
            let mut code = vec![220, 49, 0, 1];
            code.extend_from_slice(&bits.to_le_bytes());
            code.push(220);
            code.extend_from_slice(&opcode.to_le_bytes());
            code.extend_from_slice(&[0, 1, 1]);
            let program =
                program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
            let mut memory =
                Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
            let mut host = UnsupportedPortableHost;
            assert_eq!(
                invoke(
                    &program,
                    &mut memory,
                    &mut host,
                    0,
                    &[],
                    Limits::default(),
                )
                .unwrap(),
                6,
                "opcode {opcode}",
            );
        }
    }
}

#[test]
fn float_z_and_g32_accesses_keep_their_own_guards() {
    // A `z` access traps on a null base before it adds its displacement.
    let mut code = vec![220, 49, 0, 0];
    code.extend_from_slice(&(1.5_f64).to_bits().to_le_bytes());
    code.extend_from_slice(&[220, 31, 0, 1]);
    code.extend_from_slice(&16_i32.to_le_bytes());
    code.extend_from_slice(&[0, 1]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;
    assert_eq!(
        invoke(
            &program(&code),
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

    // With a base it stores, and its little-endian load reads it back.
    let mut code = vec![71, 1];
    code.extend_from_slice(&8_u64.to_le_bytes());
    code.extend_from_slice(&[220, 49, 0, 0]);
    code.extend_from_slice(&(1.5_f64).to_bits().to_le_bytes());
    code.extend_from_slice(&[220, 31, 0, 1]);
    code.extend_from_slice(&8_i32.to_le_bytes());
    code.extend_from_slice(&[0, 220, 29, 0, 2, 1]);
    code.extend_from_slice(&8_i32.to_le_bytes());
    code.extend_from_slice(&[220, 45, 0, 0, 2, 1]);
    let stored = program_returning(&code, vec![AbiParam::normal(AbiType::I64)]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;
    assert_eq!(
        invoke(&stored, &mut memory, &mut host, 0, &[], Limits::default())
            .unwrap(),
        (1.5_f64).to_bits(),
    );
    assert_eq!(
        &memory.linear().as_slice()[16..24],
        &(1.5_f64).to_bits().to_le_bytes(),
    );

    // A `g32` access refuses an address its own packed bound excludes.
    let bound_register = 2_u32;
    let address_register = 3_u32;
    let bits = (bound_register << 21) | (address_register << 16) | 8;
    let mut code = vec![68, 2, 12, 68, 3, 0];
    code.extend_from_slice(&[220, 49, 0, 0]);
    code.extend_from_slice(&(1.5_f64).to_bits().to_le_bytes());
    code.push(220);
    code.extend_from_slice(&35_u16.to_le_bytes());
    code.extend_from_slice(&bits.to_le_bytes());
    code.extend_from_slice(&[0, 1]);
    let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
    let mut host = UnsupportedPortableHost;
    assert_eq!(
        invoke(
            &program(&code),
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
fn guarded_addresses_cannot_escape_linear_memory_into_the_private_stack() {
    const BASE: u32 = 1;
    const BOUND: u32 = 2;
    const WASM: u32 = 3;

    for (opcode, bound_in_memory) in
        [(153_u8, false), (157, false), (163, true), (167, true)]
    {
        let mut code = vec![71, WASM as u8];
        code.extend_from_slice(&PORTABLE_STACK_BASE.to_le_bytes());
        if !bound_in_memory {
            code.extend_from_slice(&[71, BOUND as u8]);
            code.extend_from_slice(&u64::MAX.to_le_bytes());
        }

        let bits = (BASE << 26) | (BOUND << 21) | (WASM << 16);
        code.push(opcode);
        if opcode % 10 < 6 {
            code.push(0);
        }
        code.extend_from_slice(&bits.to_le_bytes());
        if opcode % 10 >= 6 {
            code.push(0);
        }
        code.push(1);

        let mut memory = Memory::new([0_u8; PAGE_SIZE], 1, &[], &[]).unwrap();
        if bound_in_memory {
            memory.store_little(0, 8, u64::MAX, 1, 1).unwrap();
        }
        let mut host = UnsupportedPortableHost;
        assert_eq!(
            invoke(
                &program(&code),
                &mut memory,
                &mut host,
                0,
                &[],
                Limits::default(),
            )
            .unwrap_err()
            .kind(),
            ErrorKind::MemoryOutOfBounds,
            "opcode {opcode}",
        );
    }
}
