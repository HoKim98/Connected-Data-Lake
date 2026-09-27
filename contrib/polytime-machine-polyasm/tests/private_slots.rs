//! Private slot identities survive emission, linking and independent decoding.

use polyasm_format::{
    bank::IntegerFile,
    decode::decoded,
    decode_container, decode_sections,
    executable::{OperandSite, instructions},
    ir::Attributes,
    operands::{self, OpCode},
    register::{Banked, Register},
    spill::Slot,
};
use polytime_backend_interpret::{
    Calling, Environment, InterpretBackend, InterpretOptions, Reach,
};
use polytime_backend_jit::analysis::Bodies;
use polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    machine::{Emitter, Finishing, Labeled, Selecting},
    portable::{
        decode::{Program, decode},
        link::{Linkable, RawFunction, link},
    },
};
use polytime_machine_polyasm::{
    Body, OPERAND_OFFSET, PolyasmMachine, PolyasmMachineOptions, SCRATCH,
    image,
    select::{self, Selected},
};

const VALUE: u64 = 0xfedc_ba98_7654_3210;
const SLOT: Slot = Slot { index: u16::MAX };
type Fixture = PolyasmMachine<32, 512, 32>;

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

struct Case {
    register: Register,
    slot: Slot,
}

fn rows(case: Case) -> [OpCode<'static>; 2] {
    [
        OpCode::XSpill64(operands::XSpill64 {
            slot: case.slot,
            value: integer(case.register),
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(case.register),
            slot: case.slot,
        }),
    ]
}

fn loaded(bytes: &[u8]) -> Program {
    let view = decode_container(bytes).expect("the container decodes");
    let sections =
        decode_sections(view.payload()).expect("the sections decode");
    let linked = link(Linkable {
        sections: &sections,
        header: view.header(),
        heap_end: None,
    })
    .expect("the records link");
    decode(&linked.functions).expect("the independent decoder reads the rows")
}

#[test]
fn bodies_arenas_and_independent_decoders_agree_on_slot_boundaries() {
    for index in [0, 1, 255, 256, 0x1234, 0x8000, u16::MAX] {
        for register in [Register::R0, Register::R9, Register::R31] {
            for row in rows(Case {
                register,
                slot: Slot { index },
            }) {
                let mut body = Body::new(OPERAND_OFFSET);
                Emitter::emit(&mut body, &row).unwrap();
                let body = body.finish().unwrap();
                assert!(body.relocations.is_empty());
                let [low, high] = index.to_le_bytes();
                let expected = [register.number(), low, high];
                let mut records = instructions(body.stream.bytes(), 5).unwrap();
                let instruction = records.next().unwrap();
                assert_eq!(instruction.opcode(), row.opcode());
                assert_eq!(instruction.operands(), expected);
                assert!(records.next().is_none());

                let mut machine = Fixture::new(PolyasmMachineOptions::plain());
                Emitter::open(&mut machine, 0).unwrap();
                Emitter::emit(&mut machine, &row).unwrap();
                Emitter::close(&mut machine).unwrap();
                assert_eq!(machine.bytes(), expected);
                assert_eq!(machine.frames()[0].advance, 5);
                let program = loaded(&image::encode(&machine).unwrap());
                let fields =
                    program.fields(&program.body_of(0).unwrap().1[0]).unwrap();
                assert_eq!(decoded(&fields).unwrap(), row);

                let independent = decode(&[RawFunction {
                    approximate_dot: None,
                    architecture: None,
                    attributes: Attributes::NONE,
                    code: body.stream.bytes().to_vec(),
                    code_size: body.stream.code_size(),
                    name: "body".into(),
                    params: Vec::new(),
                    record: 7,
                    returns: Vec::new(),
                    start: 16,
                }])
                .unwrap();
                let fields = independent
                    .fields(&independent.body_of(7).unwrap().1[0])
                    .unwrap();
                assert_eq!(decoded(&fields).unwrap(), row);
            }
        }
    }
}

#[test]
fn selection_retains_every_u16_slot_separately_from_immediates() {
    let mut output = [0; SCRATCH];
    for index in 0..=u16::MAX {
        for row in rows(Case {
            register: Register::R31,
            slot: Slot { index },
        }) {
            let selected = select::flattened(&row);
            assert_eq!(selected.spill_slot, Some(Slot { index }));
            assert_eq!(
                selected.registers,
                [Some(Register::R31), None, None, None, None, None]
            );
            assert_eq!(selected.immediate, 0);
            assert_eq!(selected.auxiliary, 0);
            assert_eq!(selected.address, None);
            assert_eq!(selected.target, None);
            assert_eq!(
                select::encode(&selected, None, &mut output).unwrap(),
                3
            );
            assert_eq!(output[0], Register::R31.number());
            assert_eq!(&output[1..3], &index.to_le_bytes());
        }
    }
}

#[test]
fn machine_selection_writes_both_fixed_tags_and_typed_slot_fields() {
    let machine = Fixture::default();
    for (row, tag) in rows(Case {
        register: Register::R9,
        slot: SLOT,
    })
    .into_iter()
    .zip([5151_u16, 5152])
    {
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
        let mut output = [0; 5];
        assert_eq!(
            Emitter::finish(
                &machine,
                Finishing {
                    emits: &selected,
                    into: &mut output,
                }
            )
            .unwrap(),
            5
        );
        assert_eq!(&output[..2], &tag.to_le_bytes());
        assert_eq!(&output[2..], &[9, 255, 255]);
    }
}

#[test]
fn absent_slots_cannot_be_substituted_by_unsigned_immediates() {
    for row in rows(Case {
        register: Register::R31,
        slot: SLOT,
    }) {
        let selected = select::flattened(&row);
        let mut output = [0; SCRATCH];
        assert!(
            select::encode(
                &Selected {
                    spill_slot: None,
                    auxiliary: u32::from(u16::MAX),
                    ..selected
                },
                None,
                &mut output
            )
            .is_err()
        );
        assert!(
            select::encode(
                &Selected {
                    registers: [None; 6],
                    ..selected
                },
                None,
                &mut output
            )
            .is_err()
        );
        assert!(select::encode(&selected, Some(0), &mut output).is_err());
    }
}

#[test]
fn malformed_wire_and_capacity_failures_do_not_publish_partial_rows() {
    for row in rows(Case {
        register: Register::R31,
        slot: SLOT,
    }) {
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &row).unwrap();
        let body = body.finish().unwrap();
        for length in 1..5 {
            assert!(instructions(&body.stream.bytes()[..length], 5).is_err());
        }
        let mut invalid = body.stream.bytes().to_vec();
        invalid[2] = 32;
        assert!(instructions(&invalid, 5).is_err());

        let mut unopened = Fixture::default();
        assert!(Emitter::emit(&mut unopened, &row).is_err());
        assert!(unopened.frames().is_empty());
        assert!(unopened.bytes().is_empty());
        let mut short = PolyasmMachine::<32, 2, 1>::default();
        Emitter::open(&mut short, 0).unwrap();
        assert!(Emitter::emit(&mut short, &row).is_err());
        assert!(short.frames().is_empty());
        assert!(short.bytes().is_empty());
        let mut full = PolyasmMachine::<32, 6, 1>::default();
        Emitter::open(&mut full, 0).unwrap();
        Emitter::emit(&mut full, &row).unwrap();
        assert!(Emitter::emit(&mut full, &row).is_err());
        assert_eq!(full.frames().len(), 1);
        assert_eq!(full.bytes(), &[31, 255, 255]);
    }
}

#[test]
fn body_call_relocations_cross_private_rows_without_reinterpreting_slots() {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::XSpill64(operands::XSpill64 {
            slot: SLOT,
            value: integer(Register::R31),
        }),
    )
    .unwrap();
    Emitter::emit(
        &mut body,
        &OpCode::Call1(operands::Call1 {
            argument0: integer(Register::R31),
            record: 19,
        }),
    )
    .unwrap();
    Emitter::emit(
        &mut body,
        &OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot: SLOT,
        }),
    )
    .unwrap();
    let body = body.finish().unwrap();
    assert_eq!(body.relocations.len(), 1);
    assert_eq!(body.relocations[0].target_index, 19);
    assert_eq!(body.relocations[0].place_offset, 5);
    assert_eq!(
        Some(body.relocations[0].offset),
        body.stream.operand_wire_offset(OperandSite {
            instruction: 1,
            operand: 1,
        })
    );
    assert_eq!(body.stream.code_size(), 17);
    let rows = instructions(body.stream.bytes(), 17)
        .unwrap()
        .collect::<Vec<_>>();
    assert_eq!(rows[0].operands(), &[31, 255, 255]);
    assert_eq!(rows[2].operands(), &[0, 255, 255]);
}

struct Lent {
    registers: [u64; 32],
    linear: [u8; 256],
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: 256,
                stack_base: 128,
                stack_bytes: 128,
                read_only_bytes: 0,
                max_access_bytes: 8,
            },
            ..Capabilities::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        panic!("private storage cannot call a host helper")
    }
}

#[test]
fn linked_container_preserves_caller_snapshot_across_call_and_branch() {
    let mut machine = Fixture::new(PolyasmMachineOptions::plain());
    Emitter::open(&mut machine, 0).unwrap();
    for (step, row) in [
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R31),
            immediate: VALUE.cast_signed(),
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: SLOT,
            value: integer(Register::R31),
        }),
        OpCode::Call1(operands::Call1 {
            argument0: integer(Register::R31),
            record: 1,
        }),
        OpCode::Jump(operands::Jump { target: 5 }),
        OpCode::Trap(operands::Trap { site: 0 }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot: SLOT,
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
    Emitter::open(&mut machine, 1).unwrap();
    for row in [
        OpCode::XSpill64(operands::XSpill64 {
            slot: SLOT,
            value: integer(Register::R0),
        }),
        OpCode::Xconst64(operands::Xconst64 {
            into: integer(Register::R0),
            immediate: 7,
        }),
        OpCode::XSpill64(operands::XSpill64 {
            slot: SLOT,
            value: integer(Register::R0),
        }),
        OpCode::XRestore64(operands::XRestore64 {
            answer: integer(Register::R0),
            slot: SLOT,
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        Emitter::emit(&mut machine, &row).unwrap();
    }
    Emitter::close(&mut machine).unwrap();
    let bytes = image::encode(&machine).unwrap();
    let program = loaded(&bytes);
    assert_eq!(
        program.body_of(0).unwrap().1[2].target_index,
        Some(program.function_by_record(1).unwrap().first)
    );
    assert_eq!(program.body_of(0).unwrap().1[3].target_index, Some(5));
    assert_eq!(program.body_of(0).unwrap().1[1].aux, u32::from(u16::MAX));
    assert_eq!(program.body_of(1).unwrap().1[0].aux, u32::from(u16::MAX));
    let bodies = Bodies::open(&bytes).unwrap();
    let mut lent = Lent {
        registers: [0; 32],
        linear: [0xa5; 256],
    };
    InterpretBackend::new(InterpretOptions::default())
        .perform::<Lent>(
            &bodies,
            Reach::Entered(bodies.entry().unwrap()),
            &mut lent,
        )
        .unwrap();
    assert_eq!(lent.registers[usize::from(Register::R0.number())], VALUE);
    assert_eq!(lent.linear, [0xa5; 256]);
}
