#![feature(const_trait_impl)]

use ::polyasm_format::{
    decode_container, decode_sections,
    executable::{self, Opcode, instructions},
    ir::Program,
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};

const SWITCH_IMMEDIATE: &str = include_str!("fixtures/switch-immediate.ll");

/// Answers the opcode and encoded operands of every step in one body.
fn selected(entry: &str) -> Vec<(Opcode, Vec<u8>)> {
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    options.opt_level = 0;
    let program = LlvmFrontend::new(options)
        .translate(SWITCH_IMMEDIATE.as_bytes())
        .expect("the switches lower");
    let bytes = Program::encoded(&program)
        .expect("the program carries an encoding")
        .to_vec();
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the sections decode");
    for section in sections {
        let Ok(image) = executable::decode(&section) else {
            continue;
        };
        for function in image.functions() {
            if function.name() != entry {
                continue;
            }
            return instructions(function.code(), function.code_size())
                .expect("the body decodes")
                .map(|step| (step.opcode(), step.operands().to_vec()))
                .collect();
        }
    }
    panic!("the image defines no record named {entry}");
}

/// Answers every signed-byte comparison immediate as its encoded bits.
fn byte_immediates(selected: &[(Opcode, Vec<u8>)], opcode: Opcode) -> Vec<u8> {
    selected
        .iter()
        .filter_map(|(held, operands)| (*held == opcode).then(|| operands[1]))
        .collect()
}

/// Answers every signed-word comparison immediate as its encoded bits.
fn word_immediates(selected: &[(Opcode, Vec<u8>)], opcode: Opcode) -> Vec<u32> {
    selected
        .iter()
        .filter_map(|(held, operands)| {
            if *held != opcode {
                return None;
            }
            operands
                .get(1..5)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u32::from_le_bytes)
        })
        .collect()
}

#[test]
fn a_word_switch_spells_each_arm_as_one_immediate_branch() {
    let held = selected("switch_i32");

    assert_eq!(
        byte_immediates(&held, Opcode::BrIfXeq32I8),
        vec![7, u8::MAX]
    );
    assert_eq!(word_immediates(&held, Opcode::BrIfXeq32I32), vec![1000]);
    assert!(
        !held
            .iter()
            .any(|(row, _)| matches!(row, Opcode::Xeq32 | Opcode::BrIf))
    );
}

#[test]
fn a_narrow_switch_compares_the_zero_extended_register_image() {
    let held = selected("switch_i8");

    assert_eq!(byte_immediates(&held, Opcode::BrIfXeq32I8), vec![7]);
    assert_eq!(word_immediates(&held, Opcode::BrIfXeq32I32), vec![255]);
    assert!(
        !held
            .iter()
            .any(|(row, _)| matches!(row, Opcode::Xeq32 | Opcode::BrIf))
    );
}

#[test]
fn a_wide_switch_fuses_only_sign_extended_word_immediates() {
    let held = selected("switch_i64");

    assert_eq!(byte_immediates(&held, Opcode::BrIfXeq64I8), vec![7]);
    assert_eq!(word_immediates(&held, Opcode::BrIfXeq64I32), vec![1000]);
    assert_eq!(
        held.iter().filter(|(row, _)| *row == Opcode::Xeq64).count(),
        1
    );
    assert_eq!(
        held.iter().filter(|(row, _)| *row == Opcode::BrIf).count(),
        1
    );
}

#[test]
fn immediate_arms_keep_their_phi_landing_stubs() {
    let held = selected("switch_phi");

    assert_eq!(byte_immediates(&held, Opcode::BrIfXeq32I8), vec![7]);
    assert_eq!(word_immediates(&held, Opcode::BrIfXeq32I32), vec![1000]);
    assert!(
        !held
            .iter()
            .any(|(row, _)| matches!(row, Opcode::Xeq32 | Opcode::BrIf))
    );
}
