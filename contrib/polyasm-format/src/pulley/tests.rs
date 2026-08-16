extern crate alloc;

use alloc::{string::ToString, vec};

use crate::ErrorKind;

use super::*;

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
fn function_abs8_uses_a_four_byte_pulley32_field_at_the_exact_end() {
    let mut image = image();
    image.functions[1].code = vec![0; 4];
    image.functions[1].relocations = vec![Relocation::new(
        0,
        RelocationKind::Abs8,
        RelocationTarget::Data,
        "read_only",
        0,
        0,
        0,
    )];

    let section = encode(&image).unwrap();
    assert_eq!(decode(&section).unwrap(), image);

    image.functions[1].relocations[0].offset = 1;
    assert_eq!(
        encode(&image).unwrap_err().kind(),
        ErrorKind::InvalidSection
    );
}

#[test]
fn data_abs8_uses_an_eight_byte_field_at_the_exact_end() {
    let mut image = image();
    image.data[0].bytes = vec![0; 8];
    image.data[0].relocations = vec![Relocation::new(
        0,
        RelocationKind::Abs8,
        RelocationTarget::Data,
        "read_only",
        0,
        0,
        0,
    )];

    let section = encode(&image).unwrap();
    assert_eq!(decode(&section).unwrap(), image);

    image.data[0].relocations[0].offset = 1;
    assert_eq!(
        encode(&image).unwrap_err().kind(),
        ErrorKind::InvalidSection
    );
}

#[test]
fn relocation_fields_must_not_overlap() {
    let mut image = image();
    image.functions[1].code = vec![0; 8];
    image.functions[1].relocations = vec![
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
    ];
    assert_eq!(
        encode(&image).unwrap_err().kind(),
        ErrorKind::InvalidSection
    );

    image.functions[1].relocations[1].offset = 4;
    let section = encode(&image).unwrap();
    assert_eq!(decode(&section).unwrap(), image);
}

#[test]
fn host_call_requires_a_numeric_syscall_target() {
    let mut image = image();
    image.functions[1].relocations[0].target = RelocationTarget::Function;

    assert_eq!(
        encode(&image).unwrap_err().kind(),
        ErrorKind::InvalidSection
    );
}

#[test]
fn names_are_only_audit_metadata_for_syscall_relocations() {
    let mut left = image();
    let mut right = image();
    left.functions[1].relocations[0].name = "audit-left".to_string();
    right.functions[1].relocations[0].name = "audit-right".to_string();

    assert_eq!(
        left.functions[1].relocations[0].target_index(),
        right.functions[1].relocations[0].target_index()
    );
}

#[test]
fn struct_return_pointer_has_no_by_value_size() {
    let mut image = image();
    image.functions[1].params.push(AbiParam::new(
        AbiType::I32,
        AbiExtension::None,
        AbiPurpose::StructReturn,
        0,
    ));

    let section = encode(&image).unwrap();
    assert_eq!(decode(&section).unwrap(), image);

    image.functions[1].params[0] = AbiParam::new(
        AbiType::I32,
        AbiExtension::None,
        AbiPurpose::StructReturn,
        16,
    );
    assert_eq!(encode(&image).unwrap_err().kind(), ErrorKind::InvalidType);
}
