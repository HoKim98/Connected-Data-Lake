//! Exact byte wiring and invocation-private storage in both execution paths.

#![feature(const_trait_impl)]

use std::{fs, process::Command};

use polyasm_format::{
    bank::IntegerFile,
    operands::{
        OpCode,
        carried::{Bswap16, Ret, XRestore64, XSpill64},
    },
    register::{Banked, Register},
    spill::Slot,
};
use polytime_machine_polyasm::Body;
use polytime_machine_verilog::{
    Emitter, Environment, VerilogMachine, VerilogMachineOptions,
};

const POISON: [u64; 4] = [
    0,
    0xffff_ffff_ffff_0000,
    0x8000_0000_0000_0000,
    0x1357_9bdf_2468_0000,
];

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

#[test]
fn every_low_sixteen_bit_value_discards_source_and_destination_poison() {
    for source in [Register::R0, Register::R1] {
        let operations = [
            OpCode::Bswap16(Bswap16 {
                into: integer(Register::R0),
                from: integer(source),
            }),
            OpCode::Ret(Ret {}),
        ];
        let mut encoder = Body::new(2);
        for operation in &operations {
            encoder.emit(operation).unwrap();
        }
        let encoded = encoder.finish().unwrap();
        let bodies = [::polytime_machine_verilog::machine::Body {
            offset: 0,
            length: u32::try_from(encoded.stream.bytes().len()).unwrap(),
            code_size: encoded.stream.code_size(),
        }];
        let mut linear = [0xa5; 32];
        let mut object = [0; 16384];
        let mut machine = VerilogMachine::<32>::new(
            ::polytime_machine_verilog::machine::Creating {
                code: encoded.stream.bytes(),
                bodies: &bodies,
                linear: &mut linear,
                object: &mut object,
                options: VerilogMachineOptions::default(),
            },
        )
        .unwrap();
        for poison in POISON {
            for value in 0..=u16::MAX {
                machine.registers().fill(u64::MAX);
                machine.registers()[usize::from(source.number())] =
                    poison | u64::from(value);
                machine.enter(0).unwrap();
                assert_eq!(
                    machine.registers()[0],
                    u64::from(value.swap_bytes())
                );
                if source != Register::R0 {
                    assert_eq!(
                        machine.registers()[1],
                        poison | u64::from(value)
                    );
                }
                assert_eq!(machine.linear(), &[0xa5; 32]);
            }
        }
    }
}

#[test]
fn all_integer_register_pairs_preserve_every_unwritten_register() {
    for into in Register::EVERY {
        for from in Register::EVERY {
            let mut encoder = Body::new(2);
            encoder
                .emit(&OpCode::Bswap16(Bswap16 {
                    into: integer(into),
                    from: integer(from),
                }))
                .unwrap();
            encoder.emit(&OpCode::Ret(Ret {})).unwrap();
            let encoded = encoder.finish().unwrap();
            let bodies = [::polytime_machine_verilog::machine::Body {
                offset: 0,
                length: u32::try_from(encoded.stream.bytes().len()).unwrap(),
                code_size: encoded.stream.code_size(),
            }];
            let mut memory = [];
            let mut object = [];
            let mut machine = VerilogMachine::<32>::new(
                ::polytime_machine_verilog::machine::Creating {
                    code: encoded.stream.bytes(),
                    bodies: &bodies,
                    linear: &mut memory,
                    object: &mut object,
                    options: VerilogMachineOptions::default(),
                },
            )
            .unwrap();
            for poison in POISON {
                let mut expected = [0x0123_4567_89ab_cdef; 32];
                expected[usize::from(from.number())] = poison | 0x12ab;
                machine.registers().copy_from_slice(&expected);
                // Invocation initializes the ABI stack pointer from memory,
                // before the first instruction reads its source register.
                let stack = polyasm_format::frame::frames_cell(
                    polyasm_format::executable::Opcode::PushFrame,
                )
                .unwrap();
                expected[usize::from(stack.number())] = 0;
                let source = u16::try_from(
                    expected[usize::from(from.number())] & u64::from(u16::MAX),
                )
                .unwrap();
                expected[usize::from(into.number())] =
                    u64::from(source.swap_bytes());
                machine.enter(0).unwrap();
                assert_eq!(machine.registers(), expected);
            }
        }
    }
}

#[test]
fn synthesized_byte_wiring_matches_every_input_and_poison_pattern() {
    let root = std::env::temp_dir()
        .join(format!("verilog-bswap16-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    for source in [Register::R0, Register::R1] {
        let mut linear = [];
        let mut object = [0; 32768];
        let mut machine = VerilogMachine::<32>::new(
            ::polytime_machine_verilog::machine::Creating {
                code: &[],
                bodies: &[::polytime_machine_verilog::machine::Body {
                    offset: 0,
                    length: 0,
                    code_size: 0,
                }],
                linear: &mut linear,
                object: &mut object,
                options: VerilogMachineOptions::default(),
            },
        )
        .unwrap();
        machine.open(0).unwrap();
        machine
            .emit(&OpCode::Bswap16(Bswap16 {
                into: integer(Register::R0),
                from: integer(source),
            }))
            .unwrap();
        machine.emit(&OpCode::Ret(Ret {})).unwrap();
        machine.close().unwrap();
        machine.emit_top().unwrap();
        let design = root.join("design.v");
        fs::write(&design, machine.emitted()).unwrap();
        let bench = root.join("bench.v");
        fs::write(&bench, format!(r#"module bench;
reg clk=0, rst=1, start=0;
reg [2047:0] arguments;
wire done, trapped;
wire [63:0] status;
reg [63:0] poison [0:3];
integer sample, pattern;
reg [15:0] expected;
polytime_top dut(.clk(clk),.rst(rst),.start(start),.record(32'd0),.arguments(arguments),.done(done),.trapped(trapped),.status(status),.mem_rdata(64'd0),.host_ready(1'b0),.host_answer(64'd0));
always #5 clk=~clk;
initial begin
poison[0]=64'h0; poison[1]=64'hffffffffffff0000; poison[2]=64'h8000000000000000; poison[3]=64'h13579bdf24680000;
for (pattern=0;pattern<4;pattern=pattern+1) begin
for (sample=0;sample<65536;sample=sample+1) begin
@(negedge clk); rst=1; start=0;
arguments={{2048{{1'b1}}}};
arguments[{source_bit} +: 64]=poison[pattern] | sample;
expected={{sample[7:0],sample[15:8]}};
@(negedge clk); rst=0; start=1;
repeat(2) @(posedge clk);
@(negedge clk);
if (done !== 1 || trapped !== 0 || status !== {{48'd0,expected}}) $fatal(1,"bswap16 input %h poison %h answer %h",sample,poison[pattern],status);
end
end
$finish;
end
endmodule
"#, source_bit=u32::from(source.number())*64)).unwrap();
        let image = root.join("image.vvp");
        let compiled = Command::new("iverilog")
            .args(["-g2012", "-s", "bench", "-o"])
            .arg(&image)
            .arg(&design)
            .arg(&bench)
            .output()
            .unwrap();
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executed = Command::new("vvp").arg(&image).output().unwrap();
        assert!(
            executed.status.success(),
            "{} {}",
            String::from_utf8_lossy(&executed.stdout),
            String::from_utf8_lossy(&executed.stderr)
        );
        let synthesized = Command::new("yosys").args(["-p", &format!("read_verilog -sv -noautowire {}; synth -top polytime_top; check",design.display())]).output().unwrap();
        assert!(
            synthesized.status.success(),
            "{}",
            String::from_utf8_lossy(&synthesized.stderr)
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn entering_another_record_discards_all_previous_private_slots() {
    let mut code = Vec::new();
    let mut bodies = Vec::new();
    for operation in [
        OpCode::XSpill64(XSpill64 {
            slot: Slot { index: 65535 },
            value: integer(Register::R31),
        }),
        OpCode::XRestore64(XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: 65535 },
        }),
    ] {
        let mut encoder = Body::new(2);
        encoder.emit(&operation).unwrap();
        encoder.emit(&OpCode::Ret(Ret {})).unwrap();
        let encoded = encoder.finish().unwrap();
        bodies.push(::polytime_machine_verilog::machine::Body {
            offset: u32::try_from(code.len()).unwrap(),
            length: u32::try_from(encoded.stream.bytes().len()).unwrap(),
            code_size: encoded.stream.code_size(),
        });
        code.extend_from_slice(encoded.stream.bytes());
    }
    let mut linear = [];
    let mut object = [];
    let mut machine = VerilogMachine::<32>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &code,
            bodies: &bodies,
            linear: &mut linear,
            object: &mut object,
            options: VerilogMachineOptions::default(),
        },
    )
    .unwrap();
    machine.registers()[31] = u64::MAX;
    machine.enter(0).unwrap();
    assert!(machine.enter(1).is_err());
    assert_eq!(machine.registers()[31], u64::MAX);
}

#[test]
fn every_private_slot_identity_retains_a_distinct_complete_value() {
    use polyasm_format::operands::carried::{Xadd64, Xconst64};
    let mut encoder = Body::new(2);
    let mut expected = 0_u64;
    for index in 0..=u16::MAX {
        let value = 0x1234_5678_0000_0000 | u64::from(index);
        expected = expected.wrapping_add(value);
        encoder
            .emit(&OpCode::Xconst64(Xconst64 {
                into: integer(Register::R1),
                immediate: value.cast_signed(),
            }))
            .unwrap();
        encoder
            .emit(&OpCode::XSpill64(XSpill64 {
                slot: Slot { index },
                value: integer(Register::R1),
            }))
            .unwrap();
    }
    for index in (0..=u16::MAX).rev() {
        encoder
            .emit(&OpCode::XRestore64(XRestore64 {
                answer: integer(Register::R1),
                slot: Slot { index },
            }))
            .unwrap();
        encoder
            .emit(&OpCode::Xadd64(Xadd64 {
                into: integer(Register::R0),
                lhs: integer(Register::R0),
                rhs: integer(Register::R1),
            }))
            .unwrap();
    }
    encoder.emit(&OpCode::Ret(Ret {})).unwrap();
    let encoded = encoder.finish().unwrap();
    let bodies = [::polytime_machine_verilog::machine::Body {
        offset: 0,
        length: u32::try_from(encoded.stream.bytes().len()).unwrap(),
        code_size: encoded.stream.code_size(),
    }];
    let mut linear = [0x5a; 32];
    let mut object = [];
    let mut machine = VerilogMachine::<32>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: encoded.stream.bytes(),
            bodies: &bodies,
            linear: &mut linear,
            object: &mut object,
            options: VerilogMachineOptions::default(),
        },
    )
    .unwrap();
    machine.enter(0).unwrap();
    assert_eq!(machine.registers()[0], expected);
    assert_eq!(machine.linear(), &[0x5a; 32]);
}

#[test]
fn narrow_register_files_cannot_silently_truncate_private_values() {
    for bits in [8, 16, 32] {
        let operations = [
            OpCode::XSpill64(XSpill64 {
                slot: Slot { index: 65535 },
                value: integer(Register::R0),
            }),
            OpCode::XRestore64(XRestore64 {
                answer: integer(Register::R0),
                slot: Slot { index: 65535 },
            }),
        ];
        for operation in operations {
            let mut encoder = Body::new(2);
            encoder.emit(&operation).unwrap();
            encoder.emit(&OpCode::Ret(Ret {})).unwrap();
            let encoded = encoder.finish().unwrap();
            let bodies = [::polytime_machine_verilog::machine::Body {
                offset: 0,
                length: u32::try_from(encoded.stream.bytes().len()).unwrap(),
                code_size: encoded.stream.code_size(),
            }];
            let options = VerilogMachineOptions {
                register_bits: bits,
                ..Default::default()
            };
            let mut linear = [];
            let mut object = [0; 16384];
            assert!(
                VerilogMachine::<32>::new(
                    ::polytime_machine_verilog::machine::Creating {
                        code: encoded.stream.bytes(),
                        bodies: &bodies,
                        linear: &mut linear,
                        object: &mut object,
                        options: options.clone()
                    }
                )
                .is_err()
            );
            let mut machine = VerilogMachine::<32>::new(
                ::polytime_machine_verilog::machine::Creating {
                    code: &[],
                    bodies: &[::polytime_machine_verilog::machine::Body {
                        offset: 0,
                        length: 0,
                        code_size: 0,
                    }],
                    linear: &mut linear,
                    object: &mut object,
                    options: options,
                },
            )
            .unwrap();
            machine.open(0).unwrap();
            let before = machine.emitted().to_vec();
            assert!(machine.emit(&operation).is_err());
            assert_eq!(machine.emitted(), before);
        }
    }
}

#[test]
fn byte_reversal_requires_the_same_width_in_execution_and_emission() {
    use polyasm_format::operands::carried::{Bswap32, Bswap64};
    for (bits, operation) in [
        (
            8,
            OpCode::Bswap16(Bswap16 {
                into: integer(Register::R0),
                from: integer(Register::R1),
            }),
        ),
        (
            16,
            OpCode::Bswap32(Bswap32 {
                into: integer(Register::R0),
                from: integer(Register::R1),
            }),
        ),
        (
            32,
            OpCode::Bswap64(Bswap64 {
                into: integer(Register::R0),
                from: integer(Register::R1),
            }),
        ),
    ] {
        let mut encoder = Body::new(2);
        encoder.emit(&operation).unwrap();
        encoder.emit(&OpCode::Ret(Ret {})).unwrap();
        let encoded = encoder.finish().unwrap();
        let bodies = [::polytime_machine_verilog::machine::Body {
            offset: 0,
            length: u32::try_from(encoded.stream.bytes().len()).unwrap(),
            code_size: encoded.stream.code_size(),
        }];
        let options = VerilogMachineOptions {
            register_bits: bits,
            ..Default::default()
        };
        let mut linear = [];
        let mut object = [0; 16384];
        assert!(
            VerilogMachine::<32>::new(
                ::polytime_machine_verilog::machine::Creating {
                    code: encoded.stream.bytes(),
                    bodies: &bodies,
                    linear: &mut linear,
                    object: &mut object,
                    options: options.clone()
                }
            )
            .is_err()
        );
        let mut machine = VerilogMachine::<32>::new(
            ::polytime_machine_verilog::machine::Creating {
                code: &[],
                bodies: &[::polytime_machine_verilog::machine::Body {
                    offset: 0,
                    length: 0,
                    code_size: 0,
                }],
                linear: &mut linear,
                object: &mut object,
                options: options,
            },
        )
        .unwrap();
        machine.open(0).unwrap();
        let before = machine.emitted().to_vec();
        assert!(machine.emit(&operation).is_err());
        assert_eq!(machine.emitted(), before);
    }
}

#[test]
fn selected_and_direct_arms_are_identical_for_byte_reversal_and_private_slots()
{
    use polyasm_format::operands::carried::{Bswap32, Bswap64};
    use polytime_core::machine::{Finishing, Selecting};
    use polytime_machine_verilog::Selected;
    let operations = [
        OpCode::XSpill64(XSpill64 {
            slot: Slot { index: 65535 },
            value: integer(Register::R31),
        }),
        OpCode::Bswap16(Bswap16 {
            into: integer(Register::R31),
            from: integer(Register::R31),
        }),
        OpCode::Bswap32(Bswap32 {
            into: integer(Register::R1),
            from: integer(Register::R31),
        }),
        OpCode::Bswap64(Bswap64 {
            into: integer(Register::R31),
            from: integer(Register::R1),
        }),
        OpCode::XRestore64(XRestore64 {
            answer: integer(Register::R0),
            slot: Slot { index: 65535 },
        }),
    ];
    let mut linear = [];
    let mut object = [0; 32768];
    let mut machine = VerilogMachine::<32>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &[],
            bodies: &[::polytime_machine_verilog::machine::Body {
                offset: 0,
                length: 0,
                code_size: 0,
            }],
            linear: &mut linear,
            object: &mut object,
            options: VerilogMachineOptions::default(),
        },
    )
    .unwrap();
    machine.open(0).unwrap();
    let start = machine.emitted().len();
    let mut selected = [Selected::default(); 5];
    for (slot, operation) in selected.iter_mut().zip(&operations) {
        machine
            .select(Selecting {
                into: std::slice::from_mut(slot),
                opcode: operation,
            })
            .unwrap();
        machine.emit(operation).unwrap();
    }
    let mut arms = [0; 16384];
    let length = machine
        .finish(Finishing {
            emits: &selected,
            into: &mut arms,
        })
        .unwrap();
    assert_eq!(&machine.emitted()[start..], &arms[..length]);
    machine.emit(&OpCode::Ret(Ret {})).unwrap();
    machine.close().unwrap();
    machine.emit_top().unwrap();
    let module = std::str::from_utf8(machine.emitted()).unwrap();
    assert!(module.contains("localparam integer PRIVATE_SLOTS = 1;"));
    assert!(module.contains("localparam integer PRIVATE_SLOT_65535 = 0;"));
}
