//! Direct-call ABI and return-stack execution in software and synthesized RTL.

#![feature(const_trait_impl)]

use std::{
    fs,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

use polyasm_format::{
    bank::IntegerFile,
    board::{FPGA_BOARDS, InstructionClass},
    executable::{InstructionRecord, InstructionStream, instructions},
    operands::{OpCode, carried::*},
    register::{Banked, Register},
};
use polytime_core::machine::{Finishing, Labeled, Selecting};
use polytime_machine_polyasm::Body;
use polytime_machine_verilog::{
    Emitter, Environment, Selected, VerilogMachine, VerilogMachineOptions,
};

const MEMORY: usize = 256;
const REGISTERS: usize = 32;
static SERIAL: AtomicU64 = AtomicU64::new(0);

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

struct Case {
    bits: u32,
    cycles: Option<u64>,
    expected: Option<u64>,
    expected_memory: Option<[u8; MEMORY]>,
    initial: [u64; REGISTERS],
    memory: [u8; MEMORY],
    records: Vec<Vec<OpCode<'static>>>,
    synthesize: bool,
    target: &'static str,
}

impl Default for Case {
    fn default() -> Self {
        Self {
            bits: 64,
            cycles: None,
            expected: Some(0),
            expected_memory: None,
            initial: [0; REGISTERS],
            memory: [0; MEMORY],
            records: Vec::new(),
            synthesize: false,
            target: FPGA_BOARDS[0].target(),
        }
    }
}

fn streams(
    records: &[Vec<OpCode<'_>>],
) -> (Vec<u8>, Vec<::polytime_machine_verilog::machine::Body>) {
    let mut bytes = Vec::new();
    let mut bodies = Vec::new();
    for record in records {
        let mut encoder = Body::new(2);
        for (index, opcode) in record.iter().enumerate() {
            encoder
                .emit_label(Labeled {
                    step: u32::try_from(index).unwrap(),
                })
                .expect("each step is a bound label");
            encoder
                .emit(opcode)
                .expect("the canonical body encoder accepts the opcode");
        }
        let emitted = encoder.finish().expect("the body encodes");
        let instructions: Vec<InstructionRecord> =
            instructions(emitted.stream.bytes(), emitted.stream.code_size())
                .expect("the canonical body is one instruction stream")
                .zip(record)
                .map(|(instruction, opcode)| {
                    let mut operands = instruction.operands().to_vec();
                    let record = match opcode {
                        OpCode::Call(call) => Some(call.record),
                        OpCode::Call1(call) => Some(call.record),
                        OpCode::Call2(call) => Some(call.record),
                        OpCode::Call3(call) => Some(call.record),
                        OpCode::Call4(call) => Some(call.record),
                        _ => None,
                    };
                    if let Some(record) = record {
                        let at = operands.len() - size_of::<u32>();
                        operands[at..].copy_from_slice(&record.to_le_bytes());
                    }
                    InstructionRecord {
                        advance: instruction.advance(),
                        opcode: instruction.opcode(),
                        operand_offset: instruction.operand_offset(),
                        operands,
                    }
                })
                .collect();
        let stream = InstructionStream::try_encoded(&instructions)
            .expect("the relocated instruction stream is valid");
        bodies.push(::polytime_machine_verilog::machine::Body {
            offset: u32::try_from(bytes.len()).unwrap(),
            length: u32::try_from(stream.bytes().len()).unwrap(),
            code_size: stream.code_size(),
        });
        bytes.extend_from_slice(stream.bytes());
    }
    (bytes, bodies)
}

fn evaluate(case: Case) {
    let (code, bodies) = streams(&case.records);
    let options = VerilogMachineOptions {
        register_bits: case.bits,
        stack_bytes: 128,
        target: case.target.into(),
        ..Default::default()
    };
    let mut memory = case.memory;
    let mut object = vec![0; 4 << 20];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &code,
            bodies: &bodies,
            linear: &mut memory,
            object: &mut object,
            options: options,
        },
    )
    .expect("the design is valid");
    machine.registers().copy_from_slice(&case.initial);
    let result = machine.enter(0);
    match case.expected {
        Some(expected) => {
            result.expect("the program returns");
            assert_eq!(machine.registers()[0], expected);
            if let Some(cycles) = case.cycles {
                assert_eq!(
                    machine.cycles(),
                    cycles,
                    "the stated board schedule holds"
                );
            }
        }
        None => assert!(result.is_err(), "the invalid call or frame must fail"),
    }
    let expected_memory = machine.linear().to_vec();
    if let Some(memory) = case.expected_memory {
        assert_eq!(
            expected_memory, memory,
            "the specified memory effect preserves every neighbor"
        );
    }
    let expected_cycles = machine.cycles();
    for (index, record) in case.records.iter().enumerate() {
        machine
            .open(u32::try_from(index).unwrap())
            .expect("the record opens");
        for opcode in record {
            let mut selected = [Selected::default()];
            machine
                .select(Selecting {
                    into: &mut selected,
                    opcode,
                })
                .expect("the opcode selects");
            let mut selected_bytes = [0; 8192];
            machine
                .finish(Finishing {
                    emits: &selected,
                    into: &mut selected_bytes,
                })
                .expect("the selected opcode writes RTL");
            machine.emit(opcode).expect("the typed opcode writes RTL");
        }
        machine.close().expect("the record closes");
    }
    machine
        .emit_top()
        .expect("one circuit contains every record");
    let source = std::str::from_utf8(machine.emitted()).expect("RTL is text");
    let root = std::env::temp_dir().join(format!(
        "verilog-calls-{}-{}",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&root).unwrap();
    let design = root.join("design.v");
    let bench = root.join("bench.v");
    let image = root.join("simulation.vvp");
    fs::write(&design, source).unwrap();
    let argument_bits = case.bits * u32::try_from(REGISTERS).unwrap();
    let mask = u64::MAX >> (64 - case.bits);
    let argument_digits = usize::try_from(case.bits / 4).unwrap();
    let arguments: String = case
        .initial
        .iter()
        .rev()
        .map(|value| {
            format!("{:0width$x}", value & mask, width = argument_digits)
        })
        .collect();
    let initial_memory: String = case
        .memory
        .iter()
        .enumerate()
        .map(|(index, value)| format!("memory[{index}] = 8'h{value:02x};\n"))
        .collect();
    let memory_assertions: String = expected_memory.iter().enumerate().map(|(index, value)| format!("if (memory[{index}] !== 8'h{value:02x}) $fatal(1, \"memory byte {index}\");\n")).collect();
    let outcome = match case.expected {
        Some(expected) => format!(
            "if (trapped !== 0 || status !== {bits}'h{expected:x}) $fatal(1, \"return value\");\nif (active_cycles !== {expected_cycles}) $fatal(1, \"cycle count %0d expected {expected_cycles}\", active_cycles);\n{memory_assertions}",
            bits = case.bits
        ),
        None => {
            "if (trapped !== 1) $fatal(1, \"invalid invocation did not trap\");"
                .into()
        }
    };
    fs::write(&bench, format!(r#"`timescale 1ns/1ps
module bench;
reg clk = 0;
reg rst = 1;
reg start = 0;
wire done, trapped, mem_lock, mem_read, mem_write, host_request;
wire [7:0] trap_kind, mem_strobe, host_ordinal;
wire [{high}:0] status, mem_wdata;
wire [31:0] mem_address;
reg [{high}:0] mem_rdata;
reg [7:0] memory [0:255];
integer byte_index, active_cycles = 0, spun = 0;
polytime_top dut (
    .clk(clk), .rst(rst), .start(start), .record(32'd0), .arguments({argument_bits}'h{arguments}),
    .done(done), .trapped(trapped), .trap_kind(trap_kind), .status(status),
    .mem_address(mem_address), .mem_lock(mem_lock), .mem_read(mem_read),
    .mem_write(mem_write), .mem_strobe(mem_strobe), .mem_wdata(mem_wdata),
    .mem_rdata(mem_rdata), .host_request(host_request), .host_ordinal(host_ordinal),
    .host_ready(1'b0), .host_answer({bits}'d0)
);
always #5 clk = ~clk;
always @* begin
    mem_rdata = 0;
    for (integer read_byte = 0; read_byte < {bytes}; read_byte = read_byte + 1)
        mem_rdata[read_byte*8 +: 8] = memory[mem_address + read_byte];
end
always @(posedge clk) begin
    if (!rst && start && !done) active_cycles <= active_cycles + 1;
    if (mem_write)
        for (integer written_byte = 0; written_byte < {bytes}; written_byte = written_byte + 1)
            if (mem_strobe[written_byte]) memory[mem_address + written_byte] <= mem_wdata[written_byte*8 +: 8];
end
initial begin
    {initial_memory}
    repeat (2) @(posedge clk);
    @(negedge clk);
    rst = 0;
    start = 1;
    while (done !== 1 && spun < 10000) begin @(posedge clk); spun = spun + 1; end
    @(negedge clk);
    if (done !== 1) $fatal(1, "execution did not terminate");
    {outcome}
    $finish;
end
endmodule
"#, bits=case.bits, high=case.bits-1, bytes=case.bits/8)).unwrap();
    let compiled = Command::new("iverilog")
        .args(["-g2012", "-s", "bench", "-o"])
        .arg(&image)
        .arg(&design)
        .arg(&bench)
        .output()
        .expect("Icarus is installed");
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executed = Command::new("vvp")
        .arg(&image)
        .output()
        .expect("vvp is installed");
    assert!(
        executed.status.success(),
        "{} {} ({})",
        String::from_utf8_lossy(&executed.stdout),
        String::from_utf8_lossy(&executed.stderr),
        root.display()
    );
    if case.synthesize {
        let script = format!(
            "read_verilog -sv -noautowire {}; synth -top polytime_top; check",
            design.display()
        );
        let synthesized = Command::new("yosys")
            .args(["-p", &script])
            .output()
            .expect("Yosys is installed");
        assert!(
            synthesized.status.success(),
            "{}",
            String::from_utf8_lossy(&synthesized.stderr)
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn each_call_arity_moves_overlapping_sources_before_the_callee_runs() {
    for board in FPGA_BOARDS {
        for bits in [32, 64] {
            for call in [
                OpCode::Call(Call { record: 1 }),
                OpCode::Call1(Call1 {
                    argument0: integer(Register::R3),
                    record: 1,
                }),
                OpCode::Call2(Call2 {
                    argument0: integer(Register::R1),
                    argument1: integer(Register::R0),
                    record: 1,
                }),
                OpCode::Call3(Call3 {
                    argument0: integer(Register::R2),
                    argument1: integer(Register::R0),
                    argument2: integer(Register::R1),
                    record: 1,
                }),
                OpCode::Call4(Call4 {
                    argument0: integer(Register::R3),
                    argument1: integer(Register::R2),
                    argument2: integer(Register::R1),
                    argument3: integer(Register::R0),
                    record: 1,
                }),
            ] {
                let expected = match &call {
                    OpCode::Call(_) => 4321,
                    OpCode::Call1(_) => 4324,
                    OpCode::Call2(_) => 4312,
                    OpCode::Call3(_) => 4213,
                    OpCode::Call4(_) => 1234,
                    _ => unreachable!(),
                };
                let mut initial = [0; REGISTERS];
                initial[..4].copy_from_slice(&[1, 2, 3, 4]);
                evaluate(Case {
                    bits,
                    cycles: Some(
                        u64::from(board.cycles(InstructionClass::Call)) + 11,
                    ),
                    expected: Some(expected),
                    initial,
                    records: vec![
                        vec![call, OpCode::Ret(Ret {})],
                        vec![
                            OpCode::Xconst64(Xconst64 {
                                into: integer(Register::R4),
                                immediate: 10,
                            }),
                            OpCode::XMul64(XMul64 {
                                into: integer(Register::R1),
                                lhs: integer(Register::R1),
                                rhs: integer(Register::R4),
                            }),
                            OpCode::Xconst64(Xconst64 {
                                into: integer(Register::R4),
                                immediate: 100,
                            }),
                            OpCode::XMul64(XMul64 {
                                into: integer(Register::R2),
                                lhs: integer(Register::R2),
                                rhs: integer(Register::R4),
                            }),
                            OpCode::Xconst64(Xconst64 {
                                into: integer(Register::R4),
                                immediate: 1000,
                            }),
                            OpCode::XMul64(XMul64 {
                                into: integer(Register::R3),
                                lhs: integer(Register::R3),
                                rhs: integer(Register::R4),
                            }),
                            OpCode::Xadd64(Xadd64 {
                                into: integer(Register::R0),
                                lhs: integer(Register::R0),
                                rhs: integer(Register::R1),
                            }),
                            OpCode::Xadd64(Xadd64 {
                                into: integer(Register::R0),
                                lhs: integer(Register::R0),
                                rhs: integer(Register::R2),
                            }),
                            OpCode::Xadd64(Xadd64 {
                                into: integer(Register::R0),
                                lhs: integer(Register::R0),
                                rhs: integer(Register::R3),
                            }),
                            OpCode::Ret(Ret {}),
                        ],
                    ],
                    target: board.target(),
                    ..Default::default()
                });
            }
        }
    }
}

#[test]
fn recursive_calls_return_at_every_level_and_bound_their_depth() {
    for depth in [0, 1, 8, 64, 65] {
        let mut initial = [0; REGISTERS];
        initial[0] = depth;
        evaluate(Case {
            initial,
            expected: (depth <= 64).then_some(depth),
            synthesize: depth == 8,
            records: vec![vec![
                OpCode::BrIfNot(BrIfNot {
                    condition: integer(Register::R0),
                    target: 4,
                }),
                OpCode::Xsub64U32(Xsub64U32 {
                    into: integer(Register::R0),
                    from: integer(Register::R0),
                    immediate: 1,
                }),
                OpCode::Call1(Call1 {
                    argument0: integer(Register::R0),
                    record: 0,
                }),
                OpCode::Xadd64U32(Xadd64U32 {
                    into: integer(Register::R0),
                    from: integer(Register::R0),
                    immediate: 1,
                }),
                OpCode::Ret(Ret {}),
            ]],
            ..Default::default()
        });
    }
}

#[test]
fn an_atomic_callee_keeps_the_borrowed_address_and_returns_the_old_value() {
    for board in FPGA_BOARDS {
        for old in [0, 41, u64::MAX] {
            let mut initial = [0; REGISTERS];
            initial[0] = 1;
            initial[1] = 8;
            let mut memory = [0x5a; MEMORY];
            memory[8..16].copy_from_slice(&old.to_le_bytes());
            let mut expected_memory = memory;
            expected_memory[8..16]
                .copy_from_slice(&old.wrapping_add(1).to_le_bytes());
            evaluate(Case {
                expected: Some(old),
                expected_memory: Some(expected_memory),
                initial,
                memory,
                records: vec![
                    vec![
                        OpCode::Call2(Call2 {
                            argument0: integer(Register::R1),
                            argument1: integer(Register::R0),
                            record: 1,
                        }),
                        OpCode::Ret(Ret {}),
                    ],
                    vec![
                        OpCode::StackAlloc32(StackAlloc32 { word: 16 }),
                        OpCode::Call(Call { record: 2 }),
                        OpCode::StackFree32(StackFree32 { word: 16 }),
                        OpCode::Ret(Ret {}),
                    ],
                    vec![
                        OpCode::AtomicAddI64Little(AtomicAddI64Little {
                            into: integer(Register::R0),
                            base: integer(Register::R0),
                            displacement: 0,
                            operand: integer(Register::R1),
                        }),
                        OpCode::Ret(Ret {}),
                    ],
                ],
                target: board.target(),
                ..Default::default()
            });
        }
    }
}

#[test]
fn a_callee_cannot_free_its_callers_stack_reservation() {
    evaluate(Case {
        expected: None,
        records: vec![
            vec![
                OpCode::StackAlloc32(StackAlloc32 { word: 16 }),
                OpCode::Call(Call { record: 1 }),
                OpCode::Ret(Ret {}),
            ],
            vec![
                OpCode::StackFree32(StackFree32 { word: 16 }),
                OpCode::Ret(Ret {}),
            ],
        ],
        ..Default::default()
    });
}

#[test]
fn nested_frames_preserve_their_own_ceiling_and_stop_at_the_memory_floor() {
    for depth in [0, 7, 8] {
        let mut initial = [0; REGISTERS];
        initial[0] = depth;
        evaluate(Case {
            initial,
            expected: (depth < 8).then_some(0),
            records: vec![vec![
                OpCode::StackAlloc32(StackAlloc32 { word: 16 }),
                OpCode::BrIfNot(BrIfNot {
                    condition: integer(Register::R0),
                    target: 4,
                }),
                OpCode::Xsub64U32(Xsub64U32 {
                    into: integer(Register::R0),
                    from: integer(Register::R0),
                    immediate: 1,
                }),
                OpCode::Call(Call { record: 0 }),
                OpCode::StackFree32(StackFree32 { word: 16 }),
                OpCode::Ret(Ret {}),
            ]],
            ..Default::default()
        });
    }
}

#[test]
fn an_unavailable_record_traps_in_both_execution_paths() {
    evaluate(Case {
        expected: None,
        records: vec![vec![
            OpCode::Call(Call { record: 99 }),
            OpCode::Ret(Ret {}),
        ]],
        ..Default::default()
    });
}

#[test]
fn private_slots_preserve_complete_caller_values_across_nested_calls_and_frames()
 {
    use polyasm_format::spill::Slot;
    for board in FPGA_BOARDS {
        let mut initial = [0; REGISTERS];
        initial[31] = 0xaabb_ccdd_0123_4567;
        initial[2] = 0xdead_beef_fedc_ba98;
        evaluate(Case {
            initial,
            expected: Some(initial[31] ^ initial[2]),
            expected_memory: Some([0xa5; MEMORY]),
            memory: [0xa5; MEMORY],
            synthesize: board.target() == FPGA_BOARDS[0].target(),
            target: board.target(),
            records: vec![
                vec![
                    OpCode::XSpill64(XSpill64 {
                        slot: Slot { index: 65535 },
                        value: integer(Register::R31),
                    }),
                    OpCode::StackAlloc32(StackAlloc32 { word: 16 }),
                    OpCode::Call1(Call1 {
                        argument0: integer(Register::R2),
                        record: 1,
                    }),
                    OpCode::StackFree32(StackFree32 { word: 16 }),
                    OpCode::Xmov(Xmov {
                        into: integer(Register::R3),
                        from: integer(Register::R0),
                    }),
                    OpCode::XRestore64(XRestore64 {
                        answer: integer(Register::R0),
                        slot: Slot { index: 65535 },
                    }),
                    OpCode::XBxor64(XBxor64 {
                        into: integer(Register::R0),
                        lhs: integer(Register::R0),
                        rhs: integer(Register::R3),
                    }),
                    OpCode::Ret(Ret {}),
                ],
                vec![
                    OpCode::XSpill64(XSpill64 {
                        slot: Slot { index: 65535 },
                        value: integer(Register::R0),
                    }),
                    OpCode::Call(Call { record: 2 }),
                    OpCode::XRestore64(XRestore64 {
                        answer: integer(Register::R0),
                        slot: Slot { index: 65535 },
                    }),
                    OpCode::Ret(Ret {}),
                ],
                vec![
                    OpCode::Xconst64(Xconst64 {
                        into: integer(Register::R0),
                        immediate: -1,
                    }),
                    OpCode::XSpill64(XSpill64 {
                        slot: Slot { index: 65535 },
                        value: integer(Register::R0),
                    }),
                    OpCode::Ret(Ret {}),
                ],
            ],
            ..Default::default()
        });
    }
}

#[test]
fn private_restore_refuses_a_slot_written_only_by_its_caller() {
    use polyasm_format::spill::Slot;
    evaluate(Case {
        expected: None,
        records: vec![
            vec![
                OpCode::XSpill64(XSpill64 {
                    slot: Slot { index: 17 },
                    value: integer(Register::R0),
                }),
                OpCode::Call(Call { record: 1 }),
                OpCode::Ret(Ret {}),
            ],
            vec![
                OpCode::XRestore64(XRestore64 {
                    answer: integer(Register::R0),
                    slot: Slot { index: 17 },
                }),
                OpCode::Ret(Ret {}),
            ],
        ],
        ..Default::default()
    });
}

#[test]
fn repeated_callee_invocations_do_not_reuse_a_previous_path_spill() {
    use polyasm_format::spill::Slot;
    evaluate(Case {
        expected: None,
        records: vec![
            vec![
                OpCode::Xzero(Xzero {
                    into: integer(Register::R1),
                }),
                OpCode::Call(Call { record: 1 }),
                OpCode::Xone(Xone {
                    into: integer(Register::R1),
                }),
                OpCode::Call(Call { record: 1 }),
                OpCode::Ret(Ret {}),
            ],
            vec![
                OpCode::BrIf(BrIf {
                    condition: integer(Register::R1),
                    target: 2,
                }),
                OpCode::XSpill64(XSpill64 {
                    slot: Slot { index: 0 },
                    value: integer(Register::R0),
                }),
                OpCode::XRestore64(XRestore64 {
                    answer: integer(Register::R0),
                    slot: Slot { index: 0 },
                }),
                OpCode::Ret(Ret {}),
            ],
        ],
        ..Default::default()
    });
}

#[test]
fn private_spills_preserve_fourteen_live_values_and_independent_slot_identities()
 {
    use polyasm_format::spill::Slot;
    let mut initial = [0; REGISTERS];
    let mut caller = Vec::new();
    let mut callee = Vec::new();
    let mut expected = 0_u64;
    for (offset, register) in
        Register::EVERY.into_iter().skip(12).take(14).enumerate()
    {
        let value = 0x0102_0304_0000_0000 + u64::try_from(offset).unwrap();
        initial[usize::from(register.number())] = value;
        expected = expected.wrapping_add(value);
        caller.push(OpCode::XSpill64(XSpill64 {
            slot: Slot {
                index: u16::try_from(offset * 4096).unwrap(),
            },
            value: integer(register),
        }));
        callee.push(OpCode::Xzero(Xzero {
            into: integer(register),
        }));
    }
    caller.push(OpCode::Call(Call { record: 1 }));
    caller.push(OpCode::Xzero(Xzero {
        into: integer(Register::R0),
    }));
    for (offset, register) in
        Register::EVERY.into_iter().skip(12).take(14).enumerate()
    {
        caller.push(OpCode::XRestore64(XRestore64 {
            answer: integer(register),
            slot: Slot {
                index: u16::try_from(offset * 4096).unwrap(),
            },
        }));
        caller.push(OpCode::Xadd64(Xadd64 {
            into: integer(Register::R0),
            lhs: integer(Register::R0),
            rhs: integer(register),
        }));
    }
    caller.push(OpCode::Ret(Ret {}));
    callee.push(OpCode::Ret(Ret {}));
    evaluate(Case {
        initial,
        expected: Some(expected),
        records: vec![caller, callee],
        ..Default::default()
    });
}

#[test]
fn recursive_private_slots_are_distinct_through_the_last_supported_frame() {
    use polyasm_format::spill::Slot;
    for depth in [0, 1, 8, 64, 65] {
        let mut initial = [0; REGISTERS];
        initial[0] = depth;
        evaluate(Case {
            initial,
            expected: (depth <= 64).then_some(depth * (depth + 1) / 2),
            records: vec![vec![
                OpCode::XSpill64(XSpill64 {
                    slot: Slot { index: 65535 },
                    value: integer(Register::R0),
                }),
                OpCode::BrIfNot(BrIfNot {
                    condition: integer(Register::R0),
                    target: 4,
                }),
                OpCode::Xsub64U32(Xsub64U32 {
                    into: integer(Register::R0),
                    from: integer(Register::R0),
                    immediate: 1,
                }),
                OpCode::Call(Call { record: 0 }),
                OpCode::XRestore64(XRestore64 {
                    answer: integer(Register::R1),
                    slot: Slot { index: 65535 },
                }),
                OpCode::Xadd64(Xadd64 {
                    into: integer(Register::R0),
                    lhs: integer(Register::R0),
                    rhs: integer(Register::R1),
                }),
                OpCode::Ret(Ret {}),
            ]],
            ..Default::default()
        });
    }
}
