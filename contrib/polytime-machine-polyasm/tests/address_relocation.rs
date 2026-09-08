use ::polyasm_format::{
    bank::IntegerFile,
    executable::{Opcode, OperandSite, RelocationKind, RelocationTarget},
    operands::{self, OpCode},
    register::{Banked, Register},
};
use ::polytime_core::{machine::Emitter, portable::abi::REGISTER_SET_WIDTH};
use ::polytime_machine_polyasm::{Body, OPERAND_OFFSET, PolyasmMachine, image};

type Fixture = PolyasmMachine<REGISTER_SET_WIDTH, 64, 4>;

#[test]
fn body_data_address_keeps_its_coordinates_and_data_relocation() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::DataAddress(operands::DataAddress {
            into: Banked {
                register: Register::R2,
                file: IntegerFile,
            },
            target_index: 17,
            target_offset: 29,
        }),
    )
    .expect("the data address emits");
    let emitted = body.finish().expect("the body closes");
    let operand = emitted
        .stream
        .operand_wire_offset(OperandSite {
            instruction: 0,
            operand: 0,
        })
        .and_then(|offset| usize::try_from(offset).ok())
        .expect("the data-address operands are present");
    assert_eq!(
        &emitted.stream.bytes()[..2],
        &Opcode::DataAddress.tag().to_le_bytes()
    );
    assert_eq!(
        &emitted.stream.bytes()[operand..operand + 9],
        &[2, 17, 0, 0, 0, 29, 0, 0, 0]
    );
    let relocation = emitted
        .relocations
        .first()
        .expect("the data address carries a relocation");
    assert_eq!(relocation.kind, RelocationKind::Absolute32);
    assert_eq!(relocation.target, RelocationTarget::Data);
    assert_eq!(relocation.target_index, 17);
    assert_eq!(relocation.target_offset, 29);
    assert_eq!(relocation.place_offset, 0);
    assert_eq!(
        Some(relocation.offset),
        emitted.stream.operand_wire_offset(OperandSite {
            instruction: 0,
            operand: 1,
        })
    );
}

#[test]
fn body_function_address_keeps_its_coordinates_and_function_relocation() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::FunctionAddress(operands::FunctionAddress {
            into: Banked {
                register: Register::R4,
                file: IntegerFile,
            },
            target_index: 31,
            target_offset: 43,
        }),
    )
    .expect("the function address emits");
    let emitted = body.finish().expect("the body closes");
    let operand = emitted
        .stream
        .operand_wire_offset(OperandSite {
            instruction: 0,
            operand: 0,
        })
        .and_then(|offset| usize::try_from(offset).ok())
        .expect("the function-address operands are present");
    assert_eq!(
        &emitted.stream.bytes()[..2],
        &Opcode::FunctionAddress.tag().to_le_bytes()
    );
    assert_eq!(
        &emitted.stream.bytes()[operand..operand + 9],
        &[4, 31, 0, 0, 0, 43, 0, 0, 0]
    );
    let relocation = emitted
        .relocations
        .first()
        .expect("the function address carries a relocation");
    assert_eq!(relocation.kind, RelocationKind::Absolute32);
    assert_eq!(relocation.target, RelocationTarget::Function);
    assert_eq!(relocation.target_index, 31);
    assert_eq!(relocation.target_offset, 43);
    assert_eq!(relocation.place_offset, 0);
    assert_eq!(
        Some(relocation.offset),
        emitted.stream.operand_wire_offset(OperandSite {
            instruction: 0,
            operand: 1,
        })
    );
}

#[test]
fn polyasm_machine_function_address_enters_the_image_as_its_own_row() {
    let mut machine = Fixture::default();
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &OpCode::FunctionAddress(operands::FunctionAddress {
            into: Banked {
                register: Register::R7,
                file: IntegerFile,
            },
            target_index: 1,
            target_offset: 0,
        }),
    )
    .expect("the function address emits");
    Emitter::close(&mut machine).expect("the record closes");
    let frame = machine.frames()[0];
    assert_eq!(frame.opcode, Opcode::FunctionAddress);
    assert_eq!(machine.operands(&frame), [7, 1, 0, 0, 0, 0, 0, 0, 0]);
    let built = image::image(&machine).expect("the image is built");
    let relocation = built.functions()[0]
        .relocations()
        .first()
        .expect("the function address carries a relocation");
    assert_eq!(relocation.kind, RelocationKind::Absolute32);
    assert_eq!(relocation.target, RelocationTarget::Function);
    assert_eq!(relocation.target_index, 1);
    assert_eq!(relocation.target_offset, 0);
    assert_eq!(relocation.place_offset, 0);
}

#[test]
fn polyasm_machine_data_address_enters_the_image_as_its_own_row() {
    let mut machine = Fixture::default();
    Emitter::open(&mut machine, 0).expect("the record opens");
    Emitter::emit(
        &mut machine,
        &OpCode::DataAddress(operands::DataAddress {
            into: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            target_index: 17,
            target_offset: 29,
        }),
    )
    .expect("the data address emits");
    Emitter::close(&mut machine).expect("the record closes");
    let frame = machine.frames()[0];
    assert_eq!(frame.opcode, Opcode::DataAddress);
    assert_eq!(machine.operands(&frame), [3, 17, 0, 0, 0, 29, 0, 0, 0]);
    let built = image::image(&machine).expect("the image is built");
    let relocation = built.functions()[0]
        .relocations()
        .first()
        .expect("the data address carries a relocation");
    assert_eq!(relocation.kind, RelocationKind::Absolute32);
    assert_eq!(relocation.target, RelocationTarget::Data);
    assert_eq!(relocation.target_index, 17);
    assert_eq!(relocation.target_offset, 29);
    assert_eq!(relocation.place_offset, 0);
}
