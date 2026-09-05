#![feature(const_trait_impl)]

use ::polyasm_format::{
    decode_container, decode_sections,
    executable::{self, Opcode},
    ir::Program,
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};

const FIXED_MEMORY_COPIES: &str = r#"
declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg)

define void @copy_eight_bytes(ptr %destination, ptr %source) {
entry:
  call void @llvm.memcpy.p0.p0.i64(ptr %destination, ptr %source, i64 8, i1 false)
  ret void
}

define void @copy_sixty_four_bytes(ptr %destination, ptr %source) {
entry:
  call void @llvm.memcpy.p0.p0.i64(ptr %destination, ptr %source, i64 64, i1 false)
  ret void
}

define void @copy_eight_bytes_late(ptr %destination, ptr %source) {
entry:
  %copied = load i64, ptr %source, align 1
  store i64 %copied, ptr %destination, align 1
  ret void
}

define void @copy_eight_bytes_same_address(ptr %address) {
entry:
  %copied = load i64, ptr %address, align 1
  store i64 %copied, ptr %address, align 1
  ret void
}

define void @copy_four_bytes_late(ptr %destination, ptr %source) {
entry:
  %copied = load i32, ptr %source, align 1
  store i32 %copied, ptr %destination, align 1
  ret void
}

define void @copy_eight_bytes_shared(ptr %destination, ptr %second, ptr %source) {
entry:
  %copied = load i64, ptr %source, align 8
  store i64 %copied, ptr %destination, align 8
  store i64 %copied, ptr %second, align 8
  ret void
}

define void @copy_eight_bytes_intervening(ptr %destination, ptr %source, ptr %flag) {
entry:
  %copied = load i64, ptr %source, align 8
  store i8 1, ptr %flag, align 1
  store i64 %copied, ptr %destination, align 8
  ret void
}

define void @copy_eight_bytes_volatile(ptr %destination, ptr %source) {
entry:
  %copied = load volatile i64, ptr %source, align 8
  store volatile i64 %copied, ptr %destination, align 8
  ret void
}

define void @copy_eight_bytes_atomic(ptr %destination, ptr %source) {
entry:
  %copied = load atomic i64, ptr %source monotonic, align 8
  store atomic i64 %copied, ptr %destination monotonic, align 8
  ret void
}

define void @copy_eight_bytes_foreign_space(ptr addrspace(1) %destination, ptr addrspace(1) %source) {
entry:
  %copied = load i64, ptr addrspace(1) %source, align 8
  store i64 %copied, ptr addrspace(1) %destination, align 8
  ret void
}
"#;

fn opcodes(entry: &str, opt_level: u8) -> Vec<Opcode> {
    let mut options = LlvmFrontendOptions::default();
    options.entry = entry.into();
    options.opt_level = opt_level;
    let program = LlvmFrontend::new(options)
        .translate(FIXED_MEMORY_COPIES.as_bytes())
        .unwrap_or_else(|error| panic!("{entry} lowers: {error}"));
    let bytes = Program::encoded(&program)
        .expect("the program carries its own encoding")
        .to_vec();
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the section table decodes");
    let mut selected = Vec::new();
    for section in sections {
        let Ok(image) = executable::decode(&section) else {
            continue;
        };
        for function in image.functions() {
            if function.name() != entry {
                continue;
            }
            selected.extend(
                function
                    .instructions()
                    .map(|instruction| instruction.opcode()),
            );
        }
    }
    selected
}

#[test]
fn fixed_copy_lengths_select_their_own_opcodes() {
    for (entry, expected) in [
        ("copy_eight_bytes", Opcode::MemoryCopy8),
        ("copy_sixty_four_bytes", Opcode::MemoryCopy64),
        ("copy_eight_bytes_late", Opcode::MemoryCopy8),
        ("copy_eight_bytes_same_address", Opcode::MemoryCopy8),
    ] {
        let selected = opcodes(entry, 0);
        assert_eq!(
            selected
                .iter()
                .filter(|opcode| **opcode == expected)
                .count(),
            1,
            "{entry}: {selected:?}"
        );
        assert_eq!(
            selected
                .iter()
                .filter(|opcode| **opcode == Opcode::MemoryCopy)
                .count(),
            0,
            "{entry}: {selected:?}"
        );
    }
}

#[test]
fn optimized_fixed_copy_selects_its_own_opcode_after_llvm() {
    for (entry, expected) in [
        ("copy_eight_bytes", Opcode::MemoryCopy8),
        ("copy_sixty_four_bytes", Opcode::MemoryCopy64),
    ] {
        let selected = opcodes(entry, 3);
        assert_eq!(
            selected
                .iter()
                .filter(|opcode| **opcode == expected)
                .count(),
            1,
            "{entry}: {selected:?}"
        );
        assert!(
            !selected.contains(&Opcode::XLoad64LeO32),
            "{entry}: {selected:?}"
        );
        assert!(
            !selected.contains(&Opcode::XStore64LeO32),
            "{entry}: {selected:?}"
        );
    }
}

#[test]
fn only_an_exact_single_use_plain_adjacent_pair_is_folded() {
    for entry in [
        "copy_eight_bytes_shared",
        "copy_eight_bytes_intervening",
        "copy_eight_bytes_volatile",
        "copy_eight_bytes_atomic",
        "copy_eight_bytes_foreign_space",
        "copy_four_bytes_late",
    ] {
        let selected = opcodes(entry, 0);
        assert!(
            !selected.contains(&Opcode::MemoryCopy8),
            "{entry}: {selected:?}"
        );
    }
}
