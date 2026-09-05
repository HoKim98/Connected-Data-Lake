#![feature(const_trait_impl)]

use polyasm_format::{
    decode_container, decode_sections,
    executable::{self, Opcode, OperandLayout},
    ir::Program,
};
use polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};

const OPAQUE_IDENTITY: &str = r#"
target triple = "wasm32-unknown-unknown"

declare void @llvm.assume(i1)

@reused = global i64 7

define i32 @opaque_identity(i32 %value) {
entry:
  %opaque = call i32 asm sideeffect "", "=r,0,~{memory}"(i32 %value)
  %equal = icmp eq i32 %opaque, %opaque
  call void @llvm.assume(i1 %equal)
  ret i32 %opaque
}

define i32 @opaque_constant_branch() {
entry:
  %opaque = call i32 asm sideeffect "", "=r,0,~{memory}"(i32 64)
  %equal = icmp eq i32 %opaque, 64
  br i1 %equal, label %yes, label %no
yes:
  ret i32 1
no:
  ret i32 0
}

define void @void_barrier(i32 %value) {
entry:
  call void asm sideeffect "", "r,~{memory}"(i32 %value)
  ret void
}

define i32 @fused_equality_branch(i32 %value) {
entry:
  %equal = icmp eq i32 %value, 1000
  br i1 %equal, label %yes, label %no
yes:
  ret i32 1
no:
  ret i32 0
}

define i64 @reused_address() {
entry:
  %first = load i64, ptr @reused, align 8
  %second = load i64, ptr @reused, align 8
  %sum = add i64 %first, %second
  ret i64 %sum
}
"#;

#[test]
fn opaque_identity_and_void_barrier_enter_no_body() {
    let mut options = LlvmFrontendOptions::default();
    options.entry = "opaque_identity".into();
    options.opt_level = 0;
    let program = LlvmFrontend::new(options)
        .translate(OPAQUE_IDENTITY.as_bytes())
        .expect("the opaque identities lower");
    let bytes = Program::encoded(&program)
        .expect("the program carries an encoding")
        .to_vec();
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the sections decode");
    let mut bodies = 0;
    let mut identities = 0;
    let mut comparisons = 0;
    let mut conditional_branches = 0;
    let mut fused_branches = 0;
    let mut reused_addresses = 0;
    for section in sections {
        let Ok(image) = executable::decode(&section) else {
            continue;
        };
        for function in image.functions() {
            if !matches!(
                function.name(),
                "opaque_identity"
                    | "opaque_constant_branch"
                    | "void_barrier"
                    | "fused_equality_branch"
                    | "reused_address"
            ) {
                continue;
            }
            bodies += 1;
            for instruction in function.instructions() {
                if function.name() == "opaque_identity"
                    && instruction.opcode() == Opcode::Xmov
                {
                    identities += 1;
                }
                if matches!(instruction.opcode(), Opcode::Xeq32 | Opcode::Xeq64)
                {
                    comparisons += 1;
                }
                if instruction.opcode() == Opcode::BrIf {
                    conditional_branches += 1;
                }
                if instruction.opcode() == Opcode::BrIfXeq32I32 {
                    fused_branches += 1;
                }
                if function.name() == "reused_address"
                    && instruction.opcode() == Opcode::DataAddress
                {
                    reused_addresses += 1;
                }
                assert_ne!(instruction.opcode(), Opcode::PushFrameSave);
                assert_ne!(instruction.opcode(), Opcode::PopFrameRestore);
                assert!(!matches!(
                    instruction.opcode().operand_layout(),
                    OperandLayout::Record
                        | OperandLayout::OneRegisterRecord
                        | OperandLayout::TwoRegistersRecord
                        | OperandLayout::ThreeRegistersRecord
                        | OperandLayout::FourRegistersRecord
                        | OperandLayout::RegisterIndirect
                        | OperandLayout::SyscallId
                ));
            }
        }
    }
    assert_eq!(bodies, 5);
    assert_eq!(identities, 0);
    assert_eq!(comparisons, 0);
    assert_eq!(conditional_branches, 0);
    assert_eq!(fused_branches, 1);
    assert_eq!(reused_addresses, 1);
}
