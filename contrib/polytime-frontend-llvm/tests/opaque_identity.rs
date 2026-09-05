#![feature(const_trait_impl)]

use ::polyasm_format::{
    decode_container, decode_sections,
    executable::{self, Opcode, OperandLayout},
    ir::Program,
};
use ::polytime_frontend_llvm::{
    Frontend, LlvmFrontend, options::LlvmFrontendOptions,
};

const OPAQUE_IDENTITY: &str = r#"
target triple = "wasm32-unknown-unknown"

define i32 @opaque_identity(i32 %value) {
entry:
  %opaque = call i32 asm sideeffect "", "=r,0,~{memory}"(i32 %value)
  ret i32 %opaque
}

define void @void_barrier(i32 %value) {
entry:
  call void asm sideeffect "", "r,~{memory}"(i32 %value)
  ret void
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
    for section in sections {
        let Ok(image) = executable::decode(&section) else {
            continue;
        };
        for function in image.functions() {
            if !matches!(function.name(), "opaque_identity" | "void_barrier") {
                continue;
            }
            bodies += 1;
            for instruction in function.instructions() {
                if function.name() == "opaque_identity"
                    && instruction.opcode() == Opcode::Xmov
                {
                    identities += 1;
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
    assert_eq!(bodies, 2);
    assert_ne!(identities, 0);
}
