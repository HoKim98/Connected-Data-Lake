//! Indexed float pair recognition through the container decoder and planner.

use super::*;
use crate::analysis::{Metrics, ShapeOptions, shape_ir};
use alloc::{vec, vec::Vec};
use polyasm_format::{
    Container, Header, encode_container,
    executable::{
        CallingConvention, DefinedFunction, Function, Image, InstructionRecord,
        InstructionStream, Linkage, encode,
    },
};

const THROUGH: Register = Register::R20;
const BASE: Register = Register::R21;
const INDEX: Register = Register::R22;
const FLOAT: Register = Register::R23;

#[derive(Clone)]
struct Row {
    opcode: Opcode,
    operands: Vec<u8>,
    target: Option<usize>,
}

fn row(opcode: Opcode, registers: &[Register]) -> Row {
    Row {
        opcode,
        operands: registers.iter().map(|register| register.number()).collect(),
        target: None,
    }
}

fn load(
    opcode: Opcode,
    into: Register,
    index: Register,
    scale: u8,
    displacement: i32,
) -> Row {
    let mut row = row(opcode, &[into, BASE, index]);
    row.operands.push(scale);
    row.operands.extend_from_slice(&displacement.to_le_bytes());
    row
}

fn opened(rows: Vec<Row>) -> Bodies {
    let mut pc = 0_u32;
    let starts: Vec<_> = rows
        .iter()
        .map(|row| {
            let before = pc;
            pc += 2 + row.operands.len() as u32;
            before
        })
        .collect();
    let instructions: Vec<_> = rows
        .into_iter()
        .enumerate()
        .map(|(index, mut row)| {
            if let Some(target) = row.target {
                let displacement = starts[target] as i32 - starts[index] as i32;
                let offset = row.operands.len() - 4;
                row.operands[offset..]
                    .copy_from_slice(&displacement.to_le_bytes());
            }
            InstructionRecord {
                advance: (2 + row.operands.len()) as u16,
                opcode: row.opcode,
                operand_offset: 2,
                operands: row.operands,
            }
        })
        .collect();
    let mut image = Image::empty(Some(0));
    image.push_function(Function::defined(DefinedFunction {
        alignment: 1,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: "indexed-float".into(),
        params: vec![],
        returns: vec![],
        relocations: vec![],
        stream: InstructionStream::try_encoded(&instructions).unwrap(),
    }));
    let section = encode(&image).unwrap();
    let bytes = encode_container(Container {
        domain: &[],
        header: Header {
            entry: Some(0),
            function_count: 1,
            memory_bytes: 256,
            source_count: 0,
        },
        sections: &[section],
    })
    .unwrap();
    let bodies = Bodies::open(&bytes).unwrap();
    shape_ir(&bodies, &ShapeOptions::inert(), &mut Metrics::default()).unwrap()
}

fn offered(rows: Vec<Row>) -> Vec<polytime_core::machine::FloatingIndexedLoad> {
    let bodies = opened(rows);
    let body = &bodies.bodies()[0];
    let mut planned = Vec::new();
    plan(Planning {
        bodies: &bodies,
        body,
        plugin: &(),
        capabilities: &Capabilities::NATIVE,
        plan: &mut planned,
        ending: false,
    })
    .unwrap();
    let mut arriving = Vec::new();
    let mut leaving = Vec::new();
    liveness(Liveness {
        walking: Walking {
            bodies: &bodies,
            plan: &planned,
            width: REGISTER_SET_WIDTH,
        },
        arriving: &mut arriving,
        leaving: &mut leaving,
    })
    .unwrap();
    (0..planned.len())
        .filter_map(|position| {
            floating_indexed_pair(&bodies, &planned, &leaving, position)
        })
        .collect()
}

#[test]
fn decoded_indexed_fields_and_widths_reach_the_pair_directive() {
    for (opcode, address_width, value_width, bitcast) in [
        (
            Opcode::XLoad32LeX32,
            Width::Low,
            Width::Low,
            Opcode::BitcastFloatFromInt32,
        ),
        (
            Opcode::XLoad64LeX32,
            Width::Low,
            Width::Whole,
            Opcode::BitcastFloatFromInt64,
        ),
        (
            Opcode::XLoad32LeX64,
            Width::Whole,
            Width::Low,
            Opcode::BitcastFloatFromInt32,
        ),
        (
            Opcode::XLoad64LeX64,
            Width::Whole,
            Width::Whole,
            Opcode::BitcastFloatFromInt64,
        ),
    ] {
        for scale in 0..4 {
            for displacement in [i32::MIN, -19, 0, 37, i32::MAX] {
                let pairs = offered(vec![
                    load(opcode, THROUGH, INDEX, scale, displacement),
                    row(bitcast, &[FLOAT, THROUGH]),
                    row(Opcode::Xzero, &[THROUGH]),
                    row(Opcode::Ret, &[]),
                ]);
                assert_eq!(
                    pairs,
                    [polytime_core::machine::FloatingIndexedLoad {
                        into: FLOAT,
                        base: BASE,
                        index: INDEX,
                        address_width,
                        value_width,
                        scale,
                        displacement,
                    }]
                );
            }
        }
    }
}

#[test]
fn a_later_integer_read_including_an_address_index_prevents_fusion() {
    for reader in 0..7 {
        let mut rows = vec![
            load(Opcode::XLoad64LeX32, THROUGH, INDEX, 2, -7),
            row(Opcode::BitcastFloatFromInt64, &[FLOAT, THROUGH]),
        ];
        rows.push(match reader {
            0 => row(Opcode::Xmov, &[Register::R24, THROUGH]),
            1 => load(Opcode::XLoad64LeX32, Register::R24, THROUGH, 3, 11),
            2 => {
                // Indexed stores encode base,index,scale,displacement,value.
                let mut held = row(Opcode::XStore64LeX32, &[BASE, THROUGH]);
                held.operands.push(1);
                held.operands.extend_from_slice(&5_i32.to_le_bytes());
                held.operands.push(Register::R24.number());
                held
            }
            _ => {
                let registers = polyasm_format::access::GuardedRegisters {
                    base: BASE,
                    bound: if reader % 2 == 1 { THROUGH } else { INDEX },
                    address: if reader % 2 == 0 { THROUGH } else { INDEX },
                };
                let mut held = row(
                    if reader < 5 {
                        Opcode::XLoad64LeG32
                    } else {
                        Opcode::XStore64LeG32
                    },
                    &[],
                );
                if reader < 5 {
                    held.operands.push(Register::R24.number());
                }
                held.operands.extend_from_slice(
                    &registers.into_word(17).unwrap().to_le_bytes(),
                );
                if reader >= 5 {
                    held.operands.push(Register::R24.number());
                }
                held
            }
        });
        rows.push(row(Opcode::Xzero, &[THROUGH]));
        rows.push(row(Opcode::Ret, &[]));
        assert!(
            offered(rows.clone()).is_empty(),
            "reader={reader}, steps={:?}",
            opened(rows).steps()
        );
    }
}

#[test]
fn a_branch_entering_the_bitcast_keeps_its_original_integer_source() {
    let mut branch = row(Opcode::BrIf, &[Register::R3]);
    branch.operands.extend_from_slice(&0_i32.to_le_bytes());
    branch.target = Some(2);
    assert!(
        offered(vec![
            branch,
            load(Opcode::XLoad64LeX32, THROUGH, INDEX, 0, 0),
            row(Opcode::BitcastFloatFromInt64, &[FLOAT, THROUGH]),
            row(Opcode::Xzero, &[THROUGH]),
            row(Opcode::Ret, &[]),
        ])
        .is_empty()
    );
}

fn frame(opcode: Opcode, preserved: u32) -> Row {
    let mut held = row(opcode, &[]);
    held.operands.extend_from_slice(
        &polyasm_format::saved::carried(polyasm_format::saved::FrameSave {
            extent_bytes: 64,
            preserved_mask: preserved,
        })
        .unwrap()
        .to_le_bytes(),
    );
    held
}

#[test]
fn frame_restore_kills_only_its_integer_bank_before_a_float_return() {
    for through in [Register::R16, THROUGH, Register::R31] {
        for (opcode, bitcast) in [
            (Opcode::XLoad32LeX32, Opcode::BitcastFloatFromInt32),
            (Opcode::XLoad64LeX32, Opcode::BitcastFloatFromInt64),
            (Opcode::XLoad32LeX64, Opcode::BitcastFloatFromInt32),
            (Opcode::XLoad64LeX64, Opcode::BitcastFloatFromInt64),
        ] {
            for restored in [false, true] {
                for read_before_close in [false, true] {
                    let mask = if restored {
                        polyasm_format::saved::naming(through).unwrap()
                    } else {
                        0
                    };
                    let mut rows = vec![
                        frame(Opcode::PushFrameSave, mask),
                        load(opcode, through, INDEX, 3, -7),
                        // A floating return may use the same cell number as
                        // the integer restored by the following frame close.
                        row(bitcast, &[through, through]),
                    ];
                    if read_before_close {
                        rows.push(row(Opcode::Xmov, &[Register::R4, through]));
                    }
                    rows.extend([
                        frame(Opcode::PopFrameRestore, mask),
                        row(Opcode::Fmov, &[Register::R0, through]),
                        row(Opcode::Ret, &[]),
                    ]);
                    assert_eq!(
                        offered(rows).len(),
                        usize::from(restored && !read_before_close),
                        "through={through:?}, opcode={opcode:?}, restored={restored}, read={read_before_close}",
                    );
                }
            }
        }
    }
}

#[test]
fn closing_a_frame_still_reads_its_current_stack_pointer() {
    let stack = polyasm_format::executable::STACK_POINTER;
    assert!(
        offered(vec![
            frame(Opcode::PushFrameSave, 0),
            load(Opcode::XLoad64LeX32, stack, INDEX, 0, 0),
            row(Opcode::BitcastFloatFromInt64, &[FLOAT, stack]),
            frame(Opcode::PopFrameRestore, 0),
            row(Opcode::Ret, &[]),
        ])
        .is_empty(),
        "the frame extent is added to the loaded SP; that load must remain",
    );
}
