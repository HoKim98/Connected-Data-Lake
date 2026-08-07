use polyasm::{
    DebugLocation, ErrorKind, Function, Hint, HintKind, Instruction, Module,
    Opcode, Source, SourceLanguage, Syscall, ValueType, decode, encode,
    limits::MAX_PATH_BYTES, verify,
};

fn module() -> Module {
    let mut module = Module::new(2);
    let source = module.push_source(Source::new(
        SourceLanguage::Rust,
        "sum.rs",
        b"pub fn sum(a: i64, b: i64) -> i64 { a + b }".to_vec(),
    ));
    let mut function = Function::new(
        "sum",
        vec![ValueType::I64, ValueType::I64],
        Some(ValueType::I64),
        vec![ValueType::I64, ValueType::I64, ValueType::I64],
        vec![
            Instruction::binary(Opcode::Add, ValueType::I64, 2, 0, 1),
            Instruction::return_(ValueType::I64, 2),
        ],
    );
    function.set_source(Some(source));
    function.push_hint(Hint::new(HintKind::Machine, 0, 1, 1));
    function.push_location(DebugLocation::new(0, source, 1, 42));
    module.push_function(function);
    module
}

#[test]
fn checksum_rejects_mutation() {
    let mut bytes = encode(&module()).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    assert_eq!(
        decode(&bytes).unwrap_err().kind(),
        ErrorKind::ChecksumMismatch
    );
}

#[test]
fn rejects_an_invalid_magic() {
    let mut bytes = encode(&module()).unwrap();
    bytes[..4].copy_from_slice(b"NOPE");
    assert_eq!(decode(&bytes).unwrap_err().kind(), ErrorKind::InvalidMagic);
}

#[test]
fn module_roundtrip_is_deterministic() {
    let module = module();
    let first = encode(&module).unwrap();
    assert_eq!(&first[..4], b"POLY");
    let decoded = decode(&first).unwrap();
    let second = encode(&decoded).unwrap();
    assert_eq!(module, decoded);
    assert_eq!(first, second);
}

#[test]
fn verifier_rejects_out_of_range_branch() {
    let mut module = module();
    module.functions_mut()[0].code_mut()[0] = Instruction::branch(100);
    assert_eq!(
        verify(&module).unwrap_err().kind(),
        ErrorKind::InvalidBranch
    );
}

#[test]
fn verifier_rejects_noncanonical_unused_operands() {
    let mut module = module();
    module.functions_mut()[0].code_mut()[0].immediate = 1;
    assert_eq!(
        verify(&module).unwrap_err().kind(),
        ErrorKind::InvalidInstruction
    );
}

#[test]
fn encoder_and_verifier_share_public_limits() {
    let mut module = module();
    module.push_source(Source::new(
        SourceLanguage::Rust,
        "x".repeat(MAX_PATH_BYTES + 1),
        Vec::new(),
    ));
    assert_eq!(
        verify(&module).unwrap_err().kind(),
        ErrorKind::LimitExceeded
    );
    assert_eq!(
        encode(&module).unwrap_err().kind(),
        ErrorKind::LimitExceeded
    );
}

#[test]
fn syscall_abi_is_exactly_typed() {
    let mut module = Module::new(1);
    module.push_function(Function::new(
        "read",
        vec![ValueType::U64; 4],
        Some(ValueType::U64),
        vec![ValueType::U64; 5],
        vec![
            Instruction::syscall(4, 0, Syscall::EdmaRead),
            Instruction::return_(ValueType::U64, 4),
        ],
    ));
    assert_eq!(verify(&module), Ok(()));

    module.functions_mut()[0].code_mut()[0].src1 = 3;
    assert_eq!(verify(&module).unwrap_err().kind(), ErrorKind::InvalidType);
}
