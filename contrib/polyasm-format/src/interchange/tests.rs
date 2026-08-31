extern crate alloc;

use alloc::vec;

use crate::ErrorKind;

use crate::interchange::{
    ATOMIC_FENCE_OPCODE, ATOMIC_OPCODE_BASE, AbiExtension, AbiParam,
    AbiPurpose, AbiType, AtomicAccess, AtomicInstruction, AtomicOperation,
    AtomicSpelling, ByteOrder, CallConv, Data, EXTENDED_OPCODE_ESCAPE,
    Function, Image, Linkage, REGISTER_COUNT, Relocation, RelocationKind,
    RelocationTarget, decode, decode_atomic, encode, encode_atomic,
    verify_atomic,
};

const OPERATIONS: [AtomicOperation; 14] = [
    AtomicOperation::Load,
    AtomicOperation::Store,
    AtomicOperation::CompareAndSwap,
    AtomicOperation::Add,
    AtomicOperation::Sub,
    AtomicOperation::And,
    AtomicOperation::Nand,
    AtomicOperation::Or,
    AtomicOperation::Xor,
    AtomicOperation::Exchange,
    AtomicOperation::SignedMin,
    AtomicOperation::SignedMax,
    AtomicOperation::UnsignedMin,
    AtomicOperation::UnsignedMax,
];

const SPELLINGS: [AtomicSpelling; 7] = [
    AtomicSpelling::I8,
    AtomicSpelling::I16Little,
    AtomicSpelling::I16Big,
    AtomicSpelling::I32Little,
    AtomicSpelling::I32Big,
    AtomicSpelling::I64Little,
    AtomicSpelling::I64Big,
];

fn access(
    operation: AtomicOperation,
    spelling: AtomicSpelling,
) -> AtomicAccess {
    match operation {
        AtomicOperation::Load => AtomicAccess::load(spelling, 3, 5, -7),
        AtomicOperation::Store => AtomicAccess::store(spelling, 5, -7, 9),
        _ => AtomicAccess::new(operation, spelling, 3, 5, -7, 9),
    }
}

fn image() -> Image {
    let mut image = Image::new(1);
    image.push_function(Function::syscall(
        "epipe.send",
        CallConv::Fast,
        vec![
            AbiParam::normal(AbiType::I64),
            AbiParam::normal(AbiType::I64),
            AbiParam::normal(AbiType::I64),
        ],
        vec![AbiParam::normal(AbiType::I64)],
        3,
    ));
    image.push_function(Function::defined(
        "polyasm_entry",
        Linkage::Export,
        CallConv::Fast,
        vec![],
        vec![AbiParam::normal(AbiType::I32)],
        4,
        vec![0, 0, 0, 0, 0],
        vec![Relocation::new(
            2,
            RelocationKind::HostCallU8,
            RelocationTarget::Syscall,
            "epipe.send",
            0,
            3,
            0,
        )],
    ));
    image.push_data(Data::new(
        "read_only",
        Linkage::Local,
        1,
        false,
        false,
        b"hello".to_vec(),
        vec![],
    ));
    image
}

#[test]
fn canonical_image_round_trips_exactly() {
    let section = encode(&image()).unwrap();
    let decoded = decode(&section).unwrap();

    assert_eq!(decoded, image());
    assert_eq!(encode(&decoded).unwrap(), section);
}

#[test]
fn function_abs8_uses_a_four_byte_interchange_field_at_the_exact_end() {
    let mut image = image();
    image.function_mut(1).set_code(vec![0; 4]);
    image.function_mut(1).set_relocations(vec![Relocation::new(
        0,
        RelocationKind::Abs8,
        RelocationTarget::Data,
        "read_only",
        0,
        0,
        0,
    )]);

    let section = encode(&image).unwrap();
    assert_eq!(decode(&section).unwrap(), image);

    image.function_mut(1).relocation_mut(0).set_offset(1);
    assert_eq!(
        encode(&image).unwrap_err().kind(),
        ErrorKind::InvalidSection
    );
}

#[test]
fn data_abs8_uses_an_eight_byte_field_at_the_exact_end() {
    let mut image = image();
    image.data_mut(0).set_bytes(vec![0; 8]);
    image.data_mut(0).set_relocations(vec![Relocation::new(
        0,
        RelocationKind::Abs8,
        RelocationTarget::Data,
        "read_only",
        0,
        0,
        0,
    )]);

    let section = encode(&image).unwrap();
    assert_eq!(decode(&section).unwrap(), image);

    image.data_mut(0).relocation_mut(0).set_offset(1);
    assert_eq!(
        encode(&image).unwrap_err().kind(),
        ErrorKind::InvalidSection
    );
}

#[test]
fn relocation_fields_must_not_overlap() {
    let mut image = image();
    image.function_mut(1).set_code(vec![0; 8]);
    image.function_mut(1).set_relocations(vec![
        Relocation::new(
            0,
            RelocationKind::Abs4,
            RelocationTarget::Data,
            "read_only",
            0,
            0,
            0,
        ),
        Relocation::new(
            2,
            RelocationKind::Abs4,
            RelocationTarget::Data,
            "read_only",
            0,
            0,
            0,
        ),
    ]);
    assert_eq!(
        encode(&image).unwrap_err().kind(),
        ErrorKind::InvalidSection
    );

    image.function_mut(1).relocation_mut(1).set_offset(4);
    let section = encode(&image).unwrap();
    assert_eq!(decode(&section).unwrap(), image);
}

#[test]
fn host_call_requires_a_numeric_syscall_target() {
    let mut image = image();
    image
        .function_mut(1)
        .relocation_mut(0)
        .set_target(RelocationTarget::Function);

    assert_eq!(
        encode(&image).unwrap_err().kind(),
        ErrorKind::InvalidSection
    );
}

#[test]
fn names_are_only_audit_metadata_for_syscall_relocations() {
    let mut left = image();
    let mut right = image();
    left.function_mut(1)
        .relocation_mut(0)
        .set_name("audit-left");
    right
        .function_mut(1)
        .relocation_mut(0)
        .set_name("audit-right");

    assert_eq!(
        left.functions()[1].relocations()[0].target_index(),
        right.functions()[1].relocations()[0].target_index()
    );
}

#[test]
fn struct_return_pointer_has_no_by_value_size() {
    let mut image = image();
    image.function_mut(1).push_param(AbiParam::new(
        AbiType::I32,
        AbiExtension::None,
        AbiPurpose::StructReturn,
        0,
    ));

    let section = encode(&image).unwrap();
    assert_eq!(decode(&section).unwrap(), image);

    image.function_mut(1).set_param(
        0,
        AbiParam::new(
            AbiType::I32,
            AbiExtension::None,
            AbiPurpose::StructReturn,
            16,
        ),
    );
    assert_eq!(encode(&image).unwrap_err().kind(), ErrorKind::InvalidType);
}

#[test]
fn atomic_opcodes_are_derived_from_the_free_extended_space() {
    let mut opcodes = vec![];
    for operation in OPERATIONS {
        for spelling in SPELLINGS {
            opcodes.push(access(operation, spelling).opcode());
        }
    }

    assert_eq!(ATOMIC_OPCODE_BASE, 323);
    assert_eq!(ATOMIC_FENCE_OPCODE, 421);
    assert_eq!(
        opcodes.len(),
        usize::from(ATOMIC_FENCE_OPCODE - ATOMIC_OPCODE_BASE)
    );
    for (index, opcode) in opcodes.iter().copied().enumerate() {
        assert_eq!(opcode, ATOMIC_OPCODE_BASE + index as u16);
        assert_eq!(
            AtomicOperation::from_opcode(opcode),
            Some(OPERATIONS[index / SPELLINGS.len()])
        );
        assert_eq!(
            AtomicSpelling::from_opcode(opcode),
            Some(SPELLINGS[index % SPELLINGS.len()])
        );
    }
    assert_eq!(AtomicOperation::from_opcode(ATOMIC_OPCODE_BASE - 1), None);
    assert_eq!(AtomicSpelling::from_opcode(ATOMIC_OPCODE_BASE - 1), None);
    assert_eq!(AtomicOperation::from_opcode(ATOMIC_FENCE_OPCODE), None);
    assert_eq!(AtomicSpelling::from_opcode(ATOMIC_FENCE_OPCODE), None);
}

#[test]
fn every_atomic_instruction_round_trips_exactly() {
    for operation in OPERATIONS {
        for spelling in SPELLINGS {
            let instruction =
                AtomicInstruction::Access(access(operation, spelling));
            let encoded = encode_atomic(instruction).unwrap();

            assert_eq!(encoded[0], EXTENDED_OPCODE_ESCAPE);
            assert_eq!(
                u16::from_le_bytes([encoded[1], encoded[2]]),
                instruction.opcode()
            );
            assert_eq!(encoded.len(), instruction.encoded_len());
            assert_eq!(decode_atomic(&encoded).unwrap(), instruction);
        }
    }

    let fence = AtomicInstruction::Fence;
    let encoded = encode_atomic(fence).unwrap();

    assert_eq!(encoded, vec![EXTENDED_OPCODE_ESCAPE, 165, 1]);
    assert_eq!(decode_atomic(&encoded).unwrap(), fence);
}

#[test]
fn atomic_byte_order_is_opcode_identity_and_one_byte_has_none() {
    assert_eq!(AtomicSpelling::I8.byte_order(), None);
    assert_eq!(AtomicSpelling::from_byte(SPELLINGS.len() as u8), None);
    for (little, big) in [
        (AtomicSpelling::I16Little, AtomicSpelling::I16Big),
        (AtomicSpelling::I32Little, AtomicSpelling::I32Big),
        (AtomicSpelling::I64Little, AtomicSpelling::I64Big),
    ] {
        assert_eq!(little.byte_order(), Some(ByteOrder::Little));
        assert_eq!(big.byte_order(), Some(ByteOrder::Big));
        assert_eq!(little.bytes(), big.bytes());
        assert_eq!(
            AtomicAccess::load(big, 0, 0, 0).opcode(),
            AtomicAccess::load(little, 0, 0, 0).opcode() + 1
        );
    }
}

#[test]
fn an_atomic_load_names_its_value_first_and_a_store_names_it_last() {
    let load = AtomicInstruction::Access(AtomicAccess::load(
        AtomicSpelling::I32Little,
        2,
        7,
        -4,
    ));
    let store = AtomicInstruction::Access(AtomicAccess::store(
        AtomicSpelling::I32Little,
        7,
        -4,
        2,
    ));
    let add = AtomicInstruction::Access(AtomicAccess::new(
        AtomicOperation::Add,
        AtomicSpelling::I64Big,
        2,
        7,
        -4,
        9,
    ));

    assert_eq!(
        encode_atomic(load).unwrap(),
        vec![220, 70, 1, 2, 7, 252, 255, 255, 255]
    );
    assert_eq!(
        encode_atomic(store).unwrap(),
        vec![220, 77, 1, 7, 252, 255, 255, 255, 2]
    );
    assert_eq!(
        encode_atomic(add).unwrap(),
        vec![220, 94, 1, 2, 7, 252, 255, 255, 255, 9]
    );
}

#[test]
fn an_atomic_operand_is_rejected_outside_the_register_file() {
    let exchange = AtomicInstruction::Access(AtomicAccess::new(
        AtomicOperation::Exchange,
        AtomicSpelling::I8,
        REGISTER_COUNT,
        0,
        0,
        0,
    ));
    let load = AtomicInstruction::Access(AtomicAccess::new(
        AtomicOperation::Load,
        AtomicSpelling::I8,
        1,
        2,
        0,
        3,
    ));
    let store = AtomicInstruction::Access(AtomicAccess::new(
        AtomicOperation::Store,
        AtomicSpelling::I8,
        1,
        2,
        0,
        3,
    ));

    for instruction in [exchange, load, store] {
        assert_eq!(
            encode_atomic(instruction).unwrap_err().kind(),
            ErrorKind::InvalidSection
        );
        assert_eq!(
            verify_atomic(instruction).unwrap_err().kind(),
            ErrorKind::InvalidSection
        );
    }
}

#[test]
fn atomic_decoding_rejects_truncation_trailing_bytes_and_a_free_opcode() {
    let instruction = AtomicInstruction::Access(AtomicAccess::new(
        AtomicOperation::CompareAndSwap,
        AtomicSpelling::I64Little,
        1,
        2,
        0,
        3,
    ));
    let encoded = encode_atomic(instruction).unwrap();
    for len in 0..encoded.len() {
        assert_eq!(
            decode_atomic(&encoded[..len]).unwrap_err().kind(),
            ErrorKind::UnexpectedEnd
        );
    }

    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        decode_atomic(&trailing).unwrap_err().kind(),
        ErrorKind::TrailingData
    );

    let mut escaped = encoded.clone();
    escaped[0] = 0;
    assert_eq!(
        decode_atomic(&escaped).unwrap_err().kind(),
        ErrorKind::InvalidSection
    );

    let mut upstream = encoded.clone();
    upstream[1..3].copy_from_slice(&(ATOMIC_OPCODE_BASE - 1).to_le_bytes());
    assert_eq!(
        decode_atomic(&upstream).unwrap_err().kind(),
        ErrorKind::InvalidSection
    );

    let mut foreign = encoded.clone();
    foreign[3] = REGISTER_COUNT;
    assert_eq!(
        decode_atomic(&foreign).unwrap_err().kind(),
        ErrorKind::InvalidSection
    );
}

#[test]
fn a_function_body_carries_atomic_instructions_verbatim() {
    let load = AtomicInstruction::Access(AtomicAccess::load(
        AtomicSpelling::I32Big,
        1,
        2,
        16,
    ));
    let mut image = image();
    image.function_mut(1).set_code(encode_atomic(load).unwrap());
    image.function_mut(1).set_relocations(vec![]);

    let section = encode(&image).unwrap();
    let decoded = decode(&section).unwrap();

    assert_eq!(decoded, image);
    assert_eq!(decode_atomic(decoded.functions()[1].code()).unwrap(), load);
}
