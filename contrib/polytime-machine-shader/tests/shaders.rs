//! Checks actual emitted WGSL, its register ABI, and explicit target refusals.

use polyasm_format::{
    bank::{FloatFile, IntegerFile},
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::Emitter;
use polytime_machine_shader::{Compute, Fragment, NativeMachine};

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}
fn floating(register: Register) -> Banked<FloatFile> {
    Banked {
        register,
        file: FloatFile,
    }
}

fn validate(source: &str) {
    let module = naga::front::wgsl::parse_str(source)
        .unwrap_or_else(|error| panic!("{}", error.emit_to_string(source)));
    naga::valid::Validator::new(
        naga::valid::ValidationFlags::all(),
        naga::valid::Capabilities::empty(),
    )
    .validate(&module)
    .unwrap();
}

#[test]
fn arithmetic_is_direct_wgsl_and_only_used_registers_cross_storage() {
    let mut machine = NativeMachine::default();
    machine.open(0).unwrap();
    for opcode in [
        OpCode::Xadd32(operands::Xadd32 {
            into: integer(Register::R0),
            lhs: integer(Register::R1),
            rhs: integer(Register::R2),
        }),
        OpCode::Fmul32(operands::Fmul32 {
            into: floating(Register::R0),
            lhs: floating(Register::R1),
            rhs: floating(Register::R2),
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        machine.emit(&opcode).unwrap();
    }
    machine.close().unwrap();
    let shader = machine
        .compute(Compute {
            record: 0,
            workgroup_size: 64.try_into().unwrap(),
        })
        .unwrap();
    validate(&shader.wgsl);
    assert!(shader.wgsl.contains("x0 = x1 + x2;"));
    assert!(shader.wgsl.contains("f0 = f1 * f2;"));
    assert!(!shader.wgsl.contains("switch"));
    assert!(!shader.wgsl.contains("integer[3]"));
    assert!(!shader.wgsl.contains("floating[3]"));
}

#[test]
fn render_entry_is_a_valid_vertex_and_fragment_pair() {
    let mut machine = NativeMachine::default();
    machine.open(7).unwrap();
    machine
        .emit(&OpCode::Fmul32(operands::Fmul32 {
            into: floating(Register::R0),
            lhs: floating(Register::R0),
            rhs: floating(Register::R0),
        }))
        .unwrap();
    machine
        .emit(&OpCode::FConst32(operands::FConst32 {
            into: floating(Register::R2),
            value: 0.25f32.to_bits(),
        }))
        .unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    let shader = machine
        .fragment(Fragment {
            color: polytime_machine_shader::FragmentColor::Luminance,
            record: 7,
        })
        .unwrap();
    validate(&shader.wgsl);
    assert!(shader.wgsl.contains("@vertex"));
    assert!(shader.wgsl.contains("@fragment"));
}

#[test]
fn shifts_signed_constants_and_selection_validate_without_opcode_dispatch() {
    let mut machine = NativeMachine::default();
    machine.open(0).unwrap();
    for opcode in [
        OpCode::Xconst32(operands::Xconst32 {
            into: integer(Register::R3),
            immediate: i32::MIN,
        }),
        OpCode::Xshr32S(operands::Xshr32S {
            into: integer(Register::R4),
            lhs: integer(Register::R3),
            rhs: integer(Register::R0),
        }),
        OpCode::XBxor32(operands::XBxor32 {
            into: integer(Register::R5),
            lhs: integer(Register::R4),
            rhs: integer(Register::R0),
        }),
        OpCode::XSelect32(operands::XSelect32 {
            into: integer(Register::R0),
            condition: integer(Register::R1),
            if_true: integer(Register::R4),
            if_false: integer(Register::R5),
        }),
        OpCode::FSelect32(operands::FSelect32 {
            into: floating(Register::R0),
            condition: integer(Register::R1),
            if_true: floating(Register::R4),
            if_false: floating(Register::R5),
        }),
        OpCode::Ret(operands::Ret {}),
    ] {
        machine.emit(&opcode).unwrap();
    }
    machine.close().unwrap();
    validate(
        &machine
            .compute(Compute {
                record: 0,
                workgroup_size: 1.try_into().unwrap(),
            })
            .unwrap()
            .wgsl,
    );
}

#[test]
fn portable_wgsl_absent_widths_and_control_flow_are_refused() {
    let mut machine = NativeMachine::default();
    machine.open(0).unwrap();
    assert!(
        machine
            .emit(&OpCode::Xadd64(operands::Xadd64 {
                into: integer(Register::R0),
                lhs: integer(Register::R1),
                rhs: integer(Register::R2)
            }))
            .is_err()
    );
    assert!(
        machine
            .emit(&OpCode::Jump(operands::Jump { target: 0 }))
            .is_err()
    );
    assert!(
        machine
            .emit(&OpCode::MemoryCopy(operands::MemoryCopy {
                destination: integer(Register::R0),
                source: integer(Register::R1),
                count: integer(Register::R2)
            }))
            .is_err()
    );
    assert!(
        machine
            .compute(Compute {
                record: 0,
                workgroup_size: 1.try_into().unwrap()
            })
            .is_err()
    );
    machine.close().unwrap();
    assert!(
        machine
            .compute(Compute {
                record: 9,
                workgroup_size: 1.try_into().unwrap()
            })
            .is_err()
    );
}

#[test]
fn structure_return_requires_a_complete_distinctly_named_memory_abi() {
    use polytime_machine_shader::{FragmentColor, LinearMemory, RgbaReturn};
    let mut machine = NativeMachine::default();
    assert!(
        machine
            .memory(LinearMemory {
                bytes: 1,
                initial: &[1, 2]
            })
            .is_err()
    );
    machine
        .memory(LinearMemory {
            bytes: 16,
            initial: &[],
        })
        .unwrap();
    machine.open(0).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    for offset in [1, u32::MAX] {
        assert!(
            machine
                .fragment(Fragment {
                    color: FragmentColor::Rgba(RgbaReturn {
                        address: Register::R0,
                        horizontal: Register::R0,
                        offset,
                        vertical: Register::R1,
                    }),
                    record: 0,
                })
                .is_err()
        );
    }
    assert!(
        machine
            .fragment(Fragment {
                color: FragmentColor::Rgba(RgbaReturn {
                    address: Register::R0,
                    horizontal: Register::R0,
                    offset: 0,
                    vertical: Register::R0,
                }),
                record: 0,
            })
            .is_err()
    );
}

#[test]
fn packet_context_is_never_interpreted_as_shader_linear_memory() {
    let mut machine = NativeMachine::default();
    machine.open(0).unwrap();
    assert!(
        machine
            .emit(&OpCode::PacketDataStart(operands::PacketDataStart {
                answer: integer(Register::R0),
                context: integer(Register::R1),
            }))
            .is_err()
    );
    assert!(
        machine
            .emit(&OpCode::PacketNetworkLoad16BeAbs(
                operands::PacketNetworkLoad16BeAbs {
                    answer: integer(Register::R0),
                    context: integer(Register::R1),
                    displacement: 0,
                }
            ))
            .is_err()
    );
}

#[test]
fn a_complete_large_initial_image_survives_wgsl_constant_lowering() {
    let initial: Vec<u8> = (0..249_857usize)
        .map(|address| ((address * 73) ^ (address >> 8) ^ 0xa5) as u8)
        .collect();
    let mut machine = NativeMachine::default();
    machine
        .memory(polytime_machine_shader::LinearMemory {
            bytes: 249_873,
            initial: &initial,
        })
        .unwrap();
    machine.open(0).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    let artifact = machine
        .compute(Compute {
            record: 0,
            workgroup_size: 1.try_into().unwrap(),
        })
        .unwrap();
    assert!(artifact.wgsl.len() < 1_000_000);
    assert!(!artifact.wgsl.contains("memory[0u] ="));
    let module = naga::front::wgsl::parse_str(&artifact.wgsl).unwrap();
    naga::valid::Validator::new(
        naga::valid::ValidationFlags::all(),
        naga::valid::Capabilities::empty(),
    )
    .validate(&module)
    .unwrap();
    let memory = module
        .global_variables
        .iter()
        .find(|(_, variable)| variable.name.as_deref() == Some("memory"))
        .unwrap()
        .1;
    let naga::Expression::Compose {
        components: cells, ..
    } = &module.global_expressions[memory.init.unwrap()]
    else {
        panic!("private memory must retain its complete initial constant");
    };
    let mut observed = Vec::new();
    for cell in cells {
        let naga::Expression::Compose {
            components: words, ..
        } = &module.global_expressions[*cell]
        else {
            panic!("the initial cell must retain all four words");
        };
        for word in words {
            let naga::Expression::Literal(naga::Literal::U32(value)) =
                module.global_expressions[*word]
            else {
                panic!("each initial word must retain its exact bits");
            };
            observed.extend_from_slice(&value.to_le_bytes());
        }
    }
    assert_eq!(&observed[..initial.len()], initial);
    assert!(observed[initial.len()..].iter().all(|byte| *byte == 0));
    assert_eq!(observed.len(), 249_873usize.div_ceil(16) * 16);
}
