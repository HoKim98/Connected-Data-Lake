use ::polyasm_format::{
    bank::IntegerFile,
    decode_container, decode_sections,
    executable::{
        CallingConvention, DefinedFunction, Function, Image, InstructionRecord,
        InstructionStream, Linkage, OperandSite, RelocationTarget,
    },
    ir::{Program, Site},
    operands::{self, OpCode},
    register::{Banked, Register},
};
use ::polytime_core::{
    machine::Emitter,
    portable::{
        abi::REGISTER_SET_WIDTH,
        decode::{Program as Decoded, decode},
        link::{Linkable, link},
    },
};
use ::polytime_machine_polyasm::{
    Body, Emitted, OPERAND_OFFSET, PolyasmMachine, RECORD_ALIGNMENT, image,
};

type Fixture = PolyasmMachine<REGISTER_SET_WIDTH, 64, 4>;

fn decoded_body(emitted: Emitted) -> Decoded {
    let mut built = Image::empty(Some(0));
    built.push_function(Function::defined(DefinedFunction {
        alignment: RECORD_ALIGNMENT,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: "entry".into(),
        params: Vec::new(),
        relocations: emitted.relocations,
        returns: Vec::new(),
        stream: emitted.stream,
    }));
    let bytes = image::envelope(&built, 1).expect("the body image encodes");
    let view = decode_container(&bytes).expect("the body container decodes");
    let sections =
        decode_sections(view.payload()).expect("the body sections decode");
    let linked = link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: None,
    })
    .expect("the body image links");
    decode(&linked.functions).expect("the body instructions decode")
}

#[test]
fn body_default_dispatches_memory_copy8_with_named_operands() {
    let mut body = Body::new(OPERAND_OFFSET);
    let opcode = OpCode::MemoryCopy8(operands::MemoryCopy8 {
        destination: Banked {
            register: Register::R3,
            file: IntegerFile,
        },
        source: Banked {
            register: Register::R7,
            file: IntegerFile,
        },
    });
    Emitter::emit(&mut body, &opcode).expect("the body accepts the fixed copy");
    let emitted = body.finish().expect("the body closes");
    let start = emitted
        .stream
        .operand_wire_offset(OperandSite {
            instruction: 0,
            operand: 0,
        })
        .and_then(|start| usize::try_from(start).ok())
        .expect("the operands have a wire position");
    assert_eq!(&emitted.stream.bytes()[..2], &5124_u16.to_le_bytes());
    assert_eq!(&emitted.stream.bytes()[start..start + 2], &[3, 7]);

    let program = decoded_body(emitted);
    let decoded = Program::at(
        &program,
        Site {
            record: 0,
            index: 0,
        },
    )
    .expect("the body fixed copy is present");
    let OpCode::MemoryCopy8(decoded) = decoded else {
        panic!("the body fixed copy decoded as another opcode")
    };
    assert_eq!(decoded.destination.register, Register::R3);
    assert_eq!(decoded.source.register, Register::R7);
}

#[test]
fn body_default_dispatches_memory_copy64_with_named_operands() {
    let mut body = Body::new(OPERAND_OFFSET);
    let opcode = OpCode::MemoryCopy64(operands::MemoryCopy64 {
        destination: Banked {
            register: Register::R7,
            file: IntegerFile,
        },
        source: Banked {
            register: Register::R3,
            file: IntegerFile,
        },
    });
    Emitter::emit(&mut body, &opcode).expect("the body accepts the fixed copy");
    let emitted = body.finish().expect("the body closes");
    let start = emitted
        .stream
        .operand_wire_offset(OperandSite {
            instruction: 0,
            operand: 0,
        })
        .and_then(|start| usize::try_from(start).ok())
        .expect("the operands have a wire position");
    assert_eq!(&emitted.stream.bytes()[..2], &5125_u16.to_le_bytes());
    assert_eq!(&emitted.stream.bytes()[start..start + 2], &[7, 3]);

    let program = decoded_body(emitted);
    let decoded = Program::at(
        &program,
        Site {
            record: 0,
            index: 0,
        },
    )
    .expect("the body fixed copy is present");
    let OpCode::MemoryCopy64(decoded) = decoded else {
        panic!("the body fixed copy decoded as another opcode")
    };
    assert_eq!(decoded.destination.register, Register::R7);
    assert_eq!(decoded.source.register, Register::R3);
}

#[test]
fn memory_copy8_serializes_and_decodes_as_its_named_opcode() {
    let mut machine = Fixture::default();
    Emitter::open(&mut machine, 0).expect("a record opens");
    Emitter::emit(
        &mut machine,
        &OpCode::MemoryCopy8(operands::MemoryCopy8 {
            destination: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            source: Banked {
                register: Register::R7,
                file: IntegerFile,
            },
        }),
    )
    .expect("the fixed copy emits");
    Emitter::close(&mut machine).expect("the record closes");

    let frame = machine.frames()[0];
    let stream = InstructionStream::try_encoded(&[InstructionRecord {
        advance: frame.advance,
        opcode: frame.opcode,
        operand_offset: frame.operand_offset,
        operands: machine.operands(&frame).to_vec(),
    }])
    .expect("the instruction serializes");
    assert_eq!(&stream.bytes()[..2], &5124_u16.to_le_bytes());
    assert_eq!(machine.operands(&frame), [3, 7]);

    let bytes = image::encode(&machine).expect("the image encodes");
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the sections decode");
    let linked = link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: None,
    })
    .expect("the image links");
    let program = decode(&linked.functions).expect("the instructions decode");
    let decoded = Program::at(
        &program,
        Site {
            record: 0,
            index: 0,
        },
    )
    .expect("the fixed copy is present");
    let OpCode::MemoryCopy8(decoded) = decoded else {
        panic!("the fixed copy decoded as another opcode")
    };
    assert_eq!(decoded.destination.register, Register::R3);
    assert_eq!(decoded.source.register, Register::R7);
}

#[test]
fn memory_copy64_serializes_and_decodes_as_its_named_opcode() {
    let mut machine = Fixture::default();
    Emitter::open(&mut machine, 0).expect("a record opens");
    Emitter::emit(
        &mut machine,
        &OpCode::MemoryCopy64(operands::MemoryCopy64 {
            destination: Banked {
                register: Register::R7,
                file: IntegerFile,
            },
            source: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
        }),
    )
    .expect("the fixed copy emits");
    Emitter::close(&mut machine).expect("the record closes");

    let frame = machine.frames()[0];
    let stream = InstructionStream::try_encoded(&[InstructionRecord {
        advance: frame.advance,
        opcode: frame.opcode,
        operand_offset: frame.operand_offset,
        operands: machine.operands(&frame).to_vec(),
    }])
    .expect("the instruction serializes");
    assert_eq!(&stream.bytes()[..2], &5125_u16.to_le_bytes());
    assert_eq!(machine.operands(&frame), [7, 3]);

    let bytes = image::encode(&machine).expect("the image encodes");
    let view = decode_container(&bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the sections decode");
    let linked = link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: None,
    })
    .expect("the image links");
    let program = decode(&linked.functions).expect("the instructions decode");
    let decoded = Program::at(
        &program,
        Site {
            record: 0,
            index: 0,
        },
    )
    .expect("the fixed copy is present");
    let OpCode::MemoryCopy64(decoded) = decoded else {
        panic!("the fixed copy decoded as another opcode")
    };
    assert_eq!(decoded.destination.register, Register::R7);
    assert_eq!(decoded.source.register, Register::R3);
}

#[test]
fn body_default_dispatch_preserves_a_forward_branch_target() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::BrIfNot(operands::BrIfNot {
            condition: Banked {
                register: Register::R3,
                file: IntegerFile,
            },
            target: 2,
        }),
    )
    .expect("the branch emits");
    Emitter::emit(&mut body, &OpCode::Nop(operands::Nop {}))
        .expect("the intervening row emits");
    Emitter::emit_label(
        &mut body,
        ::polytime_core::machine::Labeled { step: 2 },
    )
    .expect("the target binds");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
        .expect("the return emits");

    let program = decoded_body(body.finish().expect("the body closes"));
    let decoded = Program::at(
        &program,
        Site {
            record: 0,
            index: 0,
        },
    )
    .expect("the branch is present");
    let OpCode::BrIfNot(decoded) = decoded else {
        panic!("the branch decoded as another opcode")
    };
    assert_eq!(decoded.target, 2);
}

#[test]
fn body_default_dispatch_preserves_every_jump_table_target() {
    let mut body = Body::new(OPERAND_OFFSET);
    let targets = [Some(1), Some(2)];
    Emitter::emit(
        &mut body,
        &OpCode::BrTable32(operands::BrTable32 {
            index: Banked {
                register: Register::R7,
                file: IntegerFile,
            },
            arms: &targets,
        }),
    )
    .expect("the table emits");
    Emitter::emit_label(
        &mut body,
        ::polytime_core::machine::Labeled { step: 1 },
    )
    .expect("the first target binds");
    Emitter::emit(&mut body, &OpCode::Nop(operands::Nop {}))
        .expect("the first target emits");
    Emitter::emit_label(
        &mut body,
        ::polytime_core::machine::Labeled { step: 2 },
    )
    .expect("the second target binds");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
        .expect("the second target emits");

    let program = decoded_body(body.finish().expect("the body closes"));
    let decoded = Program::at(
        &program,
        Site {
            record: 0,
            index: 0,
        },
    )
    .expect("the table is present");
    let OpCode::BrTable32(decoded) = decoded else {
        panic!("the table decoded as another opcode")
    };
    assert_eq!(decoded.arms, targets);
}

#[test]
fn body_default_dispatch_preserves_a_call_relocation() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(&mut body, &OpCode::Call(operands::Call { record: 7 }))
        .expect("the call emits");
    let emitted = body.finish().expect("the body closes");

    assert_eq!(emitted.relocations.len(), 1);
    assert_eq!(emitted.relocations[0].target, RelocationTarget::Function);
    assert_eq!(emitted.relocations[0].target_index, 7);
}
