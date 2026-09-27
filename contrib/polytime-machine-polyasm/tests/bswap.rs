//! The dedicated narrow byte reversal keeps its identity through the wire.

use polyasm_format::{
    bank::IntegerFile,
    decode::decoded,
    decode_container, decode_sections,
    executable::{
        CallingConvention, DefinedFunction, Function, Image, Linkage, Opcode,
        OperandSite, instructions,
    },
    ir::Attributes,
    operands::{self, OpCode},
    register::{Banked, Register},
    spill::Slot,
    width::{Width, seated, width, zero_filled},
    written::{Field, Written, written},
};
use polytime_core::{
    machine::{Emitter, Finishing, Labeled, Selecting},
    portable::{
        decode::{Program, decode},
        link::{Linkable, RawFunction, link},
    },
};
use polytime_machine_polyasm::{
    Body, Emitted, OPERAND_OFFSET, PolyasmMachine, PolyasmMachineOptions,
    RECORD_ALIGNMENT, image, select::Selected,
};

type Fixture = PolyasmMachine<32, 256, 32>;

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn loaded(bytes: &[u8]) -> Program {
    let container = decode_container(bytes).unwrap();
    let sections = decode_sections(container.payload()).unwrap();
    let linked = link(Linkable {
        sections: &sections,
        header: container.header(),
        heap_end: None,
    })
    .unwrap();
    decode(&linked.functions).unwrap()
}

fn encoded(bodies: Vec<Emitted>) -> Vec<u8> {
    let mut built = Image::empty(Some(0));
    for (index, body) in bodies.into_iter().enumerate() {
        built.push_function(Function::defined(DefinedFunction {
            alignment: RECORD_ALIGNMENT,
            call_conv: CallingConvention::Fast,
            linkage: Linkage::Export,
            name: format!("record{index}"),
            params: Vec::new(),
            relocations: body.relocations,
            returns: Vec::new(),
            stream: body.stream,
        }));
    }
    image::envelope(&built, 1).unwrap()
}

#[test]
fn every_register_pair_roundtrips_through_body_arena_and_selection() {
    for into in Register::EVERY {
        for from in Register::EVERY {
            let row = OpCode::Bswap16(operands::Bswap16 {
                into: integer(into),
                from: integer(from),
            });
            let expected = [into.number(), from.number()];
            let mut body = Body::new(OPERAND_OFFSET);
            Emitter::emit(&mut body, &row).unwrap();
            let body = body.finish().unwrap();
            assert!(body.relocations.is_empty());
            assert_eq!(body.stream.code_size(), 4);
            assert_eq!(&body.stream.bytes()[..2], &[0x21, 0x14]);
            let framed = instructions(body.stream.bytes(), 4)
                .unwrap()
                .collect::<Vec<_>>();
            assert_eq!(framed.len(), 1);
            assert_eq!(framed[0].opcode(), Opcode::Bswap16);
            assert_eq!(framed[0].operands(), expected);
            let program = decode(&[RawFunction {
                approximate_dot: None,
                architecture: None,
                attributes: Attributes::NONE,
                code: body.stream.bytes().to_vec(),
                code_size: 4,
                name: "body".into(),
                params: Vec::new(),
                record: 7,
                returns: Vec::new(),
                start: 16,
            }])
            .unwrap();
            let instruction = &program.body_of(7).unwrap().1[0];
            assert_eq!(
                decoded(&program.fields(instruction).unwrap()).unwrap(),
                row
            );

            let mut machine = Fixture::new(PolyasmMachineOptions::plain());
            Emitter::open(&mut machine, 0).unwrap();
            Emitter::emit(&mut machine, &row).unwrap();
            Emitter::close(&mut machine).unwrap();
            assert_eq!(machine.bytes(), expected);
            assert_eq!(machine.frames().len(), 1);
            let frame = machine.frames()[0];
            assert_eq!(frame.opcode, Opcode::Bswap16);
            assert_eq!(frame.advance, 4);
            assert_eq!(frame.operand_offset, 2);
            assert_eq!(frame.operand_len, 2);
            assert_eq!(frame.pc, 0);
            let program = loaded(&image::encode(&machine).unwrap());
            let instruction = &program.body_of(0).unwrap().1[0];
            assert_eq!(
                decoded(&program.fields(instruction).unwrap()).unwrap(),
                row
            );

            let mut selected = [Selected::default(); 1];
            assert_eq!(
                Emitter::select(
                    &machine,
                    Selecting {
                        opcode: &row,
                        into: &mut selected,
                    }
                )
                .unwrap(),
                1
            );
            assert_eq!(selected[0].operation, Opcode::Bswap16);
            assert_eq!(
                selected[0].registers,
                [Some(into), Some(from), None, None, None, None]
            );
            assert_eq!(selected[0].spill_slot, None);
            assert_eq!(selected[0].address, None);
            assert_eq!(selected[0].target, None);
            let mut output = [0; 4];
            assert_eq!(
                Emitter::finish(
                    &machine,
                    Finishing {
                        emits: &selected,
                        into: &mut output,
                    }
                )
                .unwrap(),
                4
            );
            assert_eq!(output, [0x21, 0x14, into.number(), from.number()]);
        }
    }
}

#[test]
fn linked_poisoned_constants_keep_full_values_and_distinct_swap_widths() {
    for source in [
        0x0000_0000_0000_0008_u64,
        0x0000_0000_0001_0008,
        0x8000_0000_0000_0008,
        0xffff_ffff_ffff_0008,
        0xfedc_ba98_7654_3210,
    ] {
        for answer in [Register::R0, Register::R31] {
            let mut machine = Fixture::new(PolyasmMachineOptions::plain());
            Emitter::open(&mut machine, 0).unwrap();
            for row in [
                OpCode::Xconst64(operands::Xconst64 {
                    into: integer(Register::R31),
                    immediate: source.cast_signed(),
                }),
                OpCode::Bswap16(operands::Bswap16 {
                    into: integer(answer),
                    from: integer(Register::R31),
                }),
                OpCode::Bswap32(operands::Bswap32 {
                    into: integer(answer),
                    from: integer(Register::R31),
                }),
                OpCode::Bswap64(operands::Bswap64 {
                    into: integer(answer),
                    from: integer(Register::R31),
                }),
            ] {
                Emitter::emit(&mut machine, &row).unwrap();
            }
            Emitter::close(&mut machine).unwrap();
            let program = loaded(&image::encode(&machine).unwrap());
            let instructions = program.body_of(0).unwrap().1;
            assert_eq!(instructions[0].immediate.cast_unsigned(), source);
            assert_eq!(instructions[1].opcode, Opcode::Bswap16);
            assert_eq!(instructions[2].opcode, Opcode::Bswap32);
            assert_eq!(instructions[3].opcode, Opcode::Bswap64);
            assert_eq!(width(instructions[1].opcode), Some(Width::Sixteen));
            assert_eq!(width(instructions[2].opcode), Some(Width::Low));
            assert_eq!(width(instructions[3].opcode), Some(Width::Whole));
            let promise = seated(instructions[1].opcode).unwrap();
            assert_eq!(promise.bits(), 16);
            assert!(!promise.is_signed());
            assert!(zero_filled(instructions[1].opcode));
            assert_eq!(
                written(instructions[1].opcode),
                Written::One(Field::Into)
            );
            assert_eq!(
                instructions[1].regs[..2],
                [Some(answer), Some(Register::R31)]
            );
        }
    }
}

#[test]
fn body_calls_and_forward_landings_cross_swap_and_private_slot_rows() {
    let mut body = Body::new(OPERAND_OFFSET);
    let landing = body.label();
    for row in [
        OpCode::Bswap16(operands::Bswap16 {
            into: integer(Register::R31),
            from: integer(Register::R0),
        }),
        OpCode::Jump(operands::Jump {
            target: u32::try_from(landing).unwrap(),
        }),
        OpCode::Call1(operands::Call1 {
            argument0: integer(Register::R31),
            record: 1,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: Slot { index: u16::MAX },
            value: integer(Register::R31),
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: u16::MAX },
        }),
    ] {
        Emitter::emit(&mut body, &row).unwrap();
    }
    body.bind(landing).unwrap();
    Emitter::emit(
        &mut body,
        &OpCode::Bswap16(operands::Bswap16 {
            into: integer(Register::R0),
            from: integer(Register::R0),
        }),
    )
    .unwrap();
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).unwrap();
    let body = body.finish().unwrap();
    assert_eq!(body.stream.code_size(), 33);
    assert_eq!(body.relocations.len(), 1);
    assert_eq!(body.relocations[0].place_offset, 10);
    assert_eq!(body.relocations[0].target_index, 1);
    assert_eq!(
        Some(body.relocations[0].offset),
        body.stream.operand_wire_offset(OperandSite {
            instruction: 2,
            operand: 1,
        })
    );
    let mut callee = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut callee,
        &OpCode::Bswap16(operands::Bswap16 {
            into: integer(Register::R0),
            from: integer(Register::R0),
        }),
    )
    .unwrap();
    Emitter::emit(&mut callee, &OpCode::Ret(operands::Ret {})).unwrap();
    let program = loaded(&encoded(vec![body, callee.finish().unwrap()]));
    let caller = program.body_of(0).unwrap().1;
    assert_eq!(caller[1].target_index, Some(5));
    assert_eq!(
        caller[2].target_index,
        Some(program.function_by_record(1).unwrap().first)
    );
    assert_eq!(caller[3].aux, u32::from(u16::MAX));
    assert_eq!(caller[4].aux, u32::from(u16::MAX));
    assert_eq!(caller[5].opcode, Opcode::Bswap16);
}

#[test]
fn arena_backward_landings_and_calls_keep_nominal_byte_positions() {
    let mut machine = Fixture::new(PolyasmMachineOptions::plain());
    Emitter::open(&mut machine, 0).unwrap();
    for (step, row) in [
        OpCode::Bswap16(operands::Bswap16 {
            into: integer(Register::R31),
            from: integer(Register::R0),
        }),
        OpCode::Call1(operands::Call1 {
            argument0: integer(Register::R31),
            record: 1,
        }),
        OpCode::Bswap16(operands::Bswap16 {
            into: integer(Register::R31),
            from: integer(Register::R31),
        }),
        OpCode::BrIf(operands::BrIf {
            condition: integer(Register::R31),
            target: 0,
        }),
        OpCode::Ret(operands::Ret {}),
    ]
    .into_iter()
    .enumerate()
    {
        Emitter::emit_label(
            &mut machine,
            Labeled {
                step: u32::try_from(step).unwrap(),
            },
        )
        .unwrap();
        Emitter::emit(&mut machine, &row).unwrap();
    }
    Emitter::close(&mut machine).unwrap();
    assert_eq!(
        machine
            .frames()
            .iter()
            .map(|frame| frame.pc)
            .collect::<Vec<_>>(),
        [0, 4, 11, 15, 22]
    );
    Emitter::open(&mut machine, 1).unwrap();
    for row in [
        OpCode::Bswap32(operands::Bswap32 {
            into: integer(Register::R0),
            from: integer(Register::R0),
        }),
        OpCode::Bswap16(operands::Bswap16 {
            into: integer(Register::R0),
            from: integer(Register::R0),
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        Emitter::emit(&mut machine, &row).unwrap();
    }
    Emitter::close(&mut machine).unwrap();
    let program = loaded(&image::encode(&machine).unwrap());
    let caller = program.body_of(0).unwrap().1;
    let callee = program.body_of(1).unwrap().1;
    assert_eq!(caller[3].target_index, Some(0));
    assert_eq!(
        caller[1].target_index,
        Some(program.function_by_record(1).unwrap().first)
    );
    assert_eq!(callee[1].opcode, Opcode::Bswap16);
}

#[test]
fn rejected_arena_emission_does_not_publish_partial_bswap_frames() {
    let row = OpCode::Bswap16(operands::Bswap16 {
        into: integer(Register::R31),
        from: integer(Register::R0),
    });
    let mut unopened = Fixture::default();
    assert!(Emitter::emit(&mut unopened, &row).is_err());
    assert!(unopened.frames().is_empty());
    assert!(unopened.bytes().is_empty());
    let mut short = PolyasmMachine::<32, 1, 1>::default();
    Emitter::open(&mut short, 0).unwrap();
    assert!(Emitter::emit(&mut short, &row).is_err());
    assert!(short.frames().is_empty());
    assert!(short.bytes().is_empty());
    let mut full = PolyasmMachine::<32, 4, 1>::default();
    Emitter::open(&mut full, 0).unwrap();
    Emitter::emit(&mut full, &row).unwrap();
    assert!(Emitter::emit(&mut full, &row).is_err());
    assert_eq!(full.frames().len(), 1);
    assert_eq!(full.bytes(), [31, 0]);
}
