//! Atomic execution in the software model and in the emitted FPGA design.
//!
//! The registry carries ninety-eight accesses plus one fence.  Every access
//! is executed below at its declared width and byte order. Every access is
//! also simulated for each registered FPGA target, checking memory strobes,
//! transaction counts, lock duration and the board cycle table. A separate
//! circuit test hands a big-endian read-modify-write to Yosys, so accepting
//! the text is not mistaken for implementing the transaction.

#![feature(const_trait_impl)]

use ::std::{format, string::String, vec};

use ::polyasm_format::{
    access::access,
    bank::SCHEMA_SLOTS,
    board::{AtomicImplementation, FPGA_BOARDS, FpgaBoard, InstructionClass},
    decode::{Fields, decoded},
    executable::{
        AtomicOperation, ByteOrder, FIRST_ATOMIC_OPCODE, InstructionRecord,
        InstructionStream, LAST_ATOMIC_OPCODE, Opcode, OperandLayout,
    },
    operands::OpCode,
    register::Register,
};
use ::polytime_core::capability::Ordering;
use ::polytime_machine_polyasm::{
    SCRATCH,
    select::{Selected as Encoded, encode, operand_bytes},
};
use ::polytime_machine_verilog::{
    Emitter, Environment, VerilogMachine, VerilogMachineOptions,
};
use ::wasm_direct_core::primitive::Primitive;

const ADDRESS: usize = 64;
const LINEAR_BYTES: usize = 256;
const OBJECT_BYTES: usize = 4 << 20;
const OPERAND_OFFSET: u16 = 2;
const REGISTERS: usize = 8;
const OLD: u64 = 0x8877_66d5_d4b3_a291;
const OPERAND: u64 = 0x0102_0304_0506_0711;
const NO_ARMS: [Option<u32>; 0] = [];

fn options(target: &str) -> VerilogMachineOptions {
    VerilogMachineOptions {
        address_bits: 32,
        identity: 7,
        module_prefix: "polytime".into(),
        register_bits: 64,
        reset_active_high: true,
        stack_bytes: 128,
        target: target.into(),
    }
}

fn slots(
    first: Option<Register>,
    second: Option<Register>,
    third: Option<Register>,
) -> [Option<Register>; SCHEMA_SLOTS] {
    [first, second, third, None, None, None]
}

fn instruction(
    opcode: Opcode,
    registers: [Option<Register>; SCHEMA_SLOTS],
    immediate: i64,
) -> OpCode<'static> {
    decoded(&Fields {
        opcode,
        registers,
        immediate,
        auxiliary: 0,
        step: 1,
        mask: 0,
        landing: None,
        address: 0,
        target_index: 0,
        target_offset: 0,
        arms: &NO_ARMS,
        site: 0,
    })
    .expect("the registry decodes its own atomic operand layout")
}

fn atomic_instruction(opcode: Opcode) -> OpCode<'static> {
    let registers = match opcode.operand_layout() {
        OperandLayout::AtomicLoad => {
            slots(Some(Register::R2), Some(Register::R1), None)
        }
        OperandLayout::AtomicStore => {
            slots(None, Some(Register::R1), Some(Register::R3))
        }
        OperandLayout::Atomic => {
            slots(Some(Register::R2), Some(Register::R1), Some(Register::R3))
        }
        OperandLayout::None => slots(None, None, None),
        layout => panic!("{opcode:?} has non-atomic operands {layout:?}"),
    };
    instruction(opcode, registers, 0)
}

fn encoded(
    opcode: Opcode,
    registers: [Option<Register>; SCHEMA_SLOTS],
    immediate: i64,
) -> InstructionRecord {
    let selected = Encoded {
        spill_slot: Some(::polyasm_format::spill::Slot { index: 0 }),
        operation: opcode,
        registers,
        immediate,
        auxiliary: 0,
        step: Some(1),
        extent: None,
        mask: 0,
        target: None,
        address: Some(0),
        target_index: 0,
        target_offset: 0,
        entered: Some(1),
        pc: 0,
    };
    let length = operand_bytes(opcode)
        .expect("the registry gives the row an encoded operand length");
    let advance = u16::try_from_usize(length)
        .and_then(|length| length.checked_add(OPERAND_OFFSET))
        .expect("one instruction fits the format's frame length");
    let mut operands = [0_u8; SCRATCH];
    let written = encode(&selected, None, &mut operands)
        .expect("the format encodes its own atomic row");
    InstructionRecord {
        advance,
        opcode,
        operand_offset: OPERAND_OFFSET,
        operands: operands[..written].to_vec(),
    }
}

fn program(opcode: Opcode, expected: u64, operand: u64) -> InstructionStream {
    let records = [
        encoded(
            Opcode::Xconst64,
            slots(Some(Register::R1), None, None),
            i64::try_from(ADDRESS).expect("the address fits an immediate"),
        ),
        encoded(
            Opcode::Xconst64,
            slots(Some(Register::R2), None, None),
            expected.cast_signed(),
        ),
        encoded(
            Opcode::Xconst64,
            slots(Some(Register::R3), None, None),
            operand.cast_signed(),
        ),
        encoded(
            opcode,
            match opcode.operand_layout() {
                OperandLayout::AtomicLoad => {
                    slots(Some(Register::R2), Some(Register::R1), None)
                }
                OperandLayout::AtomicStore => {
                    slots(None, Some(Register::R1), Some(Register::R3))
                }
                OperandLayout::Atomic => slots(
                    Some(Register::R2),
                    Some(Register::R1),
                    Some(Register::R3),
                ),
                OperandLayout::None => slots(None, None, None),
                layout => {
                    panic!("{opcode:?} has non-atomic operands {layout:?}")
                }
            },
            0,
        ),
        encoded(Opcode::Ret, slots(None, None, None), 0),
    ];
    InstructionStream::try_encoded(&records)
        .expect("the five instructions form one canonical record")
}

const fn mask(bits: u32) -> u64 {
    if bits == u64::BITS {
        u64::MAX
    } else {
        (1_u64 << bits) - 1
    }
}

const fn signed(value: u64, bits: u32) -> i64 {
    let shift = u64::BITS - bits;
    (value << shift).cast_signed() >> shift
}

fn written(
    operation: AtomicOperation,
    old: u64,
    expected: u64,
    operand: u64,
    bits: u32,
) -> u64 {
    let answer = match operation {
        AtomicOperation::Load => old,
        AtomicOperation::Store => operand,
        AtomicOperation::CompareAndSwap => {
            if old == expected {
                operand
            } else {
                old
            }
        }
        AtomicOperation::Add => old.wrapping_add(operand),
        AtomicOperation::Sub => old.wrapping_sub(operand),
        AtomicOperation::And => old & operand,
        AtomicOperation::Nand => !(old & operand),
        AtomicOperation::Or => old | operand,
        AtomicOperation::Xor => old ^ operand,
        AtomicOperation::Exchange => operand,
        AtomicOperation::SignedMin => {
            if signed(old, bits) < signed(operand, bits) {
                old
            } else {
                operand
            }
        }
        AtomicOperation::SignedMax => {
            if signed(old, bits) > signed(operand, bits) {
                old
            } else {
                operand
            }
        }
        AtomicOperation::UnsignedMin => old.min(operand),
        AtomicOperation::UnsignedMax => old.max(operand),
    };
    answer & mask(bits)
}

fn memory_write(
    memory: &mut [u8],
    address: usize,
    width: usize,
    order: ByteOrder,
    value: u64,
) {
    for index in 0..width {
        let shift = match order {
            ByteOrder::Little => index,
            ByteOrder::Big => width - index - 1,
        } * u8::BITS as usize;
        memory[address + index] = u8::try_from((value >> shift) & 0xff)
            .expect("one memory lane is one byte");
    }
}

fn memory_read(
    memory: &[u8],
    address: usize,
    width: usize,
    order: ByteOrder,
) -> u64 {
    let mut value = 0_u64;
    for index in 0..width {
        let shift = match order {
            ByteOrder::Little => index,
            ByteOrder::Big => width - index - 1,
        } * u8::BITS as usize;
        value |= u64::from(memory[address + index]) << shift;
    }
    value
}

#[test]
fn every_atomic_row_executes_with_its_width_order_and_operation() {
    let mut walked = 0_usize;
    for target in FPGA_BOARDS {
        for tag in FIRST_ATOMIC_OPCODE.tag()..=LAST_ATOMIC_OPCODE.tag() {
            let opcode =
                Opcode::from_tag(tag).expect("the atomic run is closed");
            let stream = program(opcode, OLD, OPERAND);
            let code = stream.bytes().to_vec();
            let bodies = [::polytime_machine_verilog::machine::Body {
                offset: 0,
                length: u32::try_from_usize(code.len())
                    .expect("the record fits a body"),
                code_size: stream.code_size(),
            }];
            let mut linear = vec![0_u8; LINEAR_BYTES];
            let mut object = vec![0_u8; OBJECT_BYTES];

            let expected_destination;
            let expected_memory;
            let (width, order) = if let Some(shape) = access(opcode) {
                let width = usize::from(shape.width.bytes());
                let bits = shape.width.bits();
                let order = shape.order.unwrap_or(ByteOrder::Little);
                let old = OLD & mask(bits);
                let operand = OPERAND & mask(bits);
                memory_write(&mut linear, ADDRESS, width, order, old);
                let operation =
                    shape.atomic.expect("the run names atomics only");
                expected_destination = match operation {
                    AtomicOperation::Store => OLD,
                    AtomicOperation::Load
                    | AtomicOperation::CompareAndSwap
                    | AtomicOperation::Add
                    | AtomicOperation::Sub
                    | AtomicOperation::And
                    | AtomicOperation::Nand
                    | AtomicOperation::Or
                    | AtomicOperation::Xor
                    | AtomicOperation::Exchange
                    | AtomicOperation::SignedMin
                    | AtomicOperation::SignedMax
                    | AtomicOperation::UnsignedMin
                    | AtomicOperation::UnsignedMax => old,
                };
                expected_memory = written(operation, old, old, operand, bits);
                (width, order)
            } else {
                assert_eq!(opcode, Opcode::AtomicFence);
                expected_destination = OLD;
                expected_memory = 0;
                (8, ByteOrder::Little)
            };

            let mut machine = VerilogMachine::<REGISTERS>::new(
                ::polytime_machine_verilog::machine::Creating {
                    code: &code,
                    bodies: &bodies,
                    linear: &mut linear,
                    object: &mut object,
                    options: options(target.target()),
                },
            )
            .expect("the target accepts the atomic record");
            machine.enter(0).expect("the atomic record runs");
            let destination = Environment::registers(&mut machine)[2];
            let memory = memory_read(
                Environment::linear(&mut machine),
                ADDRESS,
                width,
                order,
            );
            assert_eq!(destination, expected_destination, "{opcode:?}");
            assert_eq!(memory, expected_memory, "{opcode:?}");
            assert_eq!(machine.retired(), 5, "{opcode:?}");
            assert_eq!(
                machine.cycles(),
                4 + u64::from(target.cycles(InstructionClass::Atomic)),
                "{opcode:?}"
            );
            walked += 1;
        }
    }
    assert_eq!(
        walked,
        99 * FPGA_BOARDS.len(),
        "the atomic run changed without this test"
    );
}

#[test]
fn every_compare_and_swap_spelling_preserves_memory_when_comparison_fails() {
    let mut walked = 0_usize;
    for target in FPGA_BOARDS {
        for tag in FIRST_ATOMIC_OPCODE.tag()..=LAST_ATOMIC_OPCODE.tag() {
            let opcode =
                Opcode::from_tag(tag).expect("the atomic run is closed");
            let Some(shape) = access(opcode) else {
                continue;
            };
            if !matches!(shape.atomic, Some(AtomicOperation::CompareAndSwap)) {
                continue;
            }
            let width = usize::from(shape.width.bytes());
            let bits = shape.width.bits();
            let order = shape.order.unwrap_or(ByteOrder::Little);
            let old = OLD & mask(bits);
            let operand = OPERAND & mask(bits);
            let expected = old ^ 1;
            let stream = program(opcode, expected, operand);
            let code = stream.bytes().to_vec();
            let bodies = [::polytime_machine_verilog::machine::Body {
                offset: 0,
                length: u32::try_from_usize(code.len())
                    .expect("the record fits a body"),
                code_size: stream.code_size(),
            }];
            let mut linear = vec![0_u8; LINEAR_BYTES];
            memory_write(&mut linear, ADDRESS, width, order, old);
            let mut object = vec![0_u8; OBJECT_BYTES];
            let mut machine = VerilogMachine::<REGISTERS>::new(
                ::polytime_machine_verilog::machine::Creating {
                    code: &code,
                    bodies: &bodies,
                    linear: &mut linear,
                    object: &mut object,
                    options: options(target.target()),
                },
            )
            .expect("the target accepts the compare-and-swap record");
            machine.enter(0).expect("compare-and-swap runs");
            assert_eq!(
                Environment::registers(&mut machine)[2],
                old,
                "{opcode:?}"
            );
            assert_eq!(
                memory_read(
                    Environment::linear(&mut machine),
                    ADDRESS,
                    width,
                    order,
                ),
                old,
                "{opcode:?}"
            );
            walked += 1;
        }
    }
    assert_eq!(
        walked,
        7 * FPGA_BOARDS.len(),
        "every board executes each CAS width and order"
    );
}

fn all_atomic_design(board: &FpgaBoard) -> String {
    let mut linear = vec![0_u8; LINEAR_BYTES];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let bodies = [::polytime_machine_verilog::machine::Body {
        offset: 0_u32,
        length: 0,
        code_size: 0,
    }];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &[],
            bodies: &bodies,
            linear: &mut linear,
            object: &mut object,
            options: options(board.target()),
        },
    )
    .expect("the registered target resolves");
    Emitter::open(&mut machine, 0).expect("the record opens");
    for tag in FIRST_ATOMIC_OPCODE.tag()..=LAST_ATOMIC_OPCODE.tag() {
        let opcode = Opcode::from_tag(tag).expect("the atomic run is closed");
        Emitter::emit(&mut machine, &atomic_instruction(opcode))
            .expect("every atomic row emits");
    }
    Emitter::emit(
        &mut machine,
        &instruction(Opcode::Ret, slots(None, None, None), 0),
    )
    .expect("the record returns");
    Emitter::close(&mut machine).expect("the record closes");
    String::from_utf8(machine.emitted().to_vec()).expect("Verilog is UTF-8")
}

fn path(named: &str, board: &FpgaBoard, extension: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "polytime-atomic-{named}-{}-{}.{}",
        board.target(),
        std::process::id(),
        extension,
    ))
}

#[test]
fn every_atomic_row_elaborates_for_every_registered_fpga_target() {
    for board in FPGA_BOARDS {
        let text = all_atomic_design(board);
        let design = path("all", board, "v");
        std::fs::write(&design, &text).expect("the design reaches a file");
        let answer = std::process::Command::new("iverilog")
            .arg("-g2012")
            .arg("-t")
            .arg("null")
            .arg("-o")
            .arg("/dev/null")
            .arg(&design)
            .output()
            .expect("Icarus Verilog is installed for the Verilog tests");
        let linted = std::process::Command::new("verilator")
            .arg("--lint-only")
            .arg(&design)
            .output()
            .expect("Verilator is installed for the Verilog tests");
        std::fs::remove_file(&design).expect("the temporary design is removed");
        assert!(
            answer.status.success(),
            "Icarus refused all atomics for {}:\n{}",
            board.target(),
            String::from_utf8_lossy(&answer.stderr),
        );
        assert!(
            linted.status.success(),
            "Verilator refused all atomics for {}:\n{}",
            board.target(),
            String::from_utf8_lossy(&linted.stderr),
        );
    }
}

fn representative_design(board: &FpgaBoard) -> String {
    let mut linear = vec![0_u8; LINEAR_BYTES];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let bodies = [::polytime_machine_verilog::machine::Body {
        offset: 0_u32,
        length: 0,
        code_size: 0,
    }];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &[],
            bodies: &bodies,
            linear: &mut linear,
            object: &mut object,
            options: options(board.target()),
        },
    )
    .expect("the registered target resolves");
    Emitter::open(&mut machine, 0).expect("the record opens");
    for held in [
        instruction(Opcode::Xconst64, slots(Some(Register::R1), None, None), 0),
        instruction(
            Opcode::Xconst64,
            slots(Some(Register::R0), None, None),
            i64::from(u32::from_be_bytes([0xde, 0xad, 0xbe, 0xef])),
        ),
        instruction(
            Opcode::Xconst64,
            slots(Some(Register::R2), None, None),
            i64::from(u32::from_be_bytes([1, 2, 3, 4])),
        ),
        instruction(
            Opcode::AtomicAddI32Big,
            slots(Some(Register::R0), Some(Register::R1), Some(Register::R2)),
            0,
        ),
        instruction(Opcode::Ret, slots(None, None, None), 0),
    ] {
        Emitter::emit(&mut machine, &held).expect("the step emits");
    }
    Emitter::close(&mut machine).expect("the record closes");
    String::from_utf8(machine.emitted().to_vec()).expect("Verilog is UTF-8")
}

fn single_atomic_design(
    board: &FpgaBoard,
    opcode: Opcode,
    expected: u64,
    operand: u64,
) -> String {
    let mut linear = vec![0_u8; LINEAR_BYTES];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let bodies = [::polytime_machine_verilog::machine::Body {
        offset: 0_u32,
        length: 0,
        code_size: 0,
    }];
    let mut machine = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: &[],
            bodies: &bodies,
            linear: &mut linear,
            object: &mut object,
            options: options(board.target()),
        },
    )
    .expect("the registered target resolves");
    Emitter::open(&mut machine, 0).expect("the record opens");
    for held in [
        instruction(Opcode::Xconst64, slots(Some(Register::R1), None, None), 0),
        instruction(
            Opcode::Xconst64,
            slots(Some(Register::R2), None, None),
            expected.cast_signed(),
        ),
        instruction(
            Opcode::Xconst64,
            slots(Some(Register::R3), None, None),
            operand.cast_signed(),
        ),
        atomic_instruction(opcode),
        instruction(
            Opcode::Xmov,
            slots(Some(Register::R0), Some(Register::R2), None),
            0,
        ),
        instruction(Opcode::Ret, slots(None, None, None), 0),
    ] {
        Emitter::emit(&mut machine, &held).expect("the step emits");
    }
    Emitter::close(&mut machine).expect("the record closes");
    String::from_utf8(machine.emitted().to_vec()).expect("Verilog is UTF-8")
}

fn physical_word(value: u64, width: usize, order: ByteOrder) -> u64 {
    let mut bytes = [0_u8; 8];
    memory_write(&mut bytes, 0, width, order, value);
    u64::from_le_bytes(bytes)
}

struct Bench<'a> {
    board: &'a FpgaBoard,
    initial: u64,
    status: u64,
    final_word: u64,
    reads: u32,
    writes: u32,
    scalar_cycles: u32,
}

fn bench(case: Bench<'_>) -> String {
    let Bench {
        board,
        initial,
        status,
        final_word,
        reads,
        writes,
        scalar_cycles,
    } = case;
    let atomic_cycles = u32::from(board.cycles(InstructionClass::Atomic));
    let lock_cycles = if reads + writes == 0 {
        0
    } else {
        atomic_cycles - 1
    };
    format!(
        "`timescale 1ns/1ps\n\
         module bench;\n\
             reg clk;\n\
             reg rst;\n\
             reg start;\n\
             wire done;\n\
             wire trapped;\n\
             wire [7:0] trap_kind;\n\
             wire [63:0] status;\n\
             wire [31:0] mem_address;\n\
             wire mem_lock;\n\
             wire mem_read;\n\
             wire mem_write;\n\
             wire [7:0] mem_strobe;\n\
             wire [63:0] mem_wdata;\n\
             wire [63:0] mem_rdata;\n\
             wire host_request;\n\
             wire [7:0] host_ordinal;\n\
             reg host_ready;\n\
             reg [63:0] host_answer;\n\
             reg [63:0] memory;\n\
             integer lock_cycles;\n\
             integer read_cycles;\n\
             integer write_cycles;\n\
             integer active_cycles;\n\
             integer spun;\n\
             assign mem_rdata = memory;\n\
             polytime_r0 dut (\n\
                 .clk(clk), .rst(rst), .start(start), .done(done),\n\
                 .trapped(trapped), .trap_kind(trap_kind), .status(status),\n\
                 .mem_address(mem_address), .mem_lock(mem_lock),\n\
                 .mem_read(mem_read), .mem_write(mem_write),\n\
                 .mem_strobe(mem_strobe), .mem_wdata(mem_wdata),\n\
                 .mem_rdata(mem_rdata), .host_request(host_request),\n\
                 .host_ordinal(host_ordinal), .host_ready(host_ready),\n\
                 .host_answer(host_answer)\n\
             );\n\
             always #5 clk = ~clk;\n\
             always @(posedge clk) begin\n\
                 if (!rst && start && !done) active_cycles <= active_cycles + 1;\n\
                 if (mem_lock) lock_cycles <= lock_cycles + 1;\n\
                 if (mem_read) read_cycles <= read_cycles + 1;\n\
                 if (mem_read && !mem_lock) $fatal(1, \"unlocked atomic read\");\n\
                 if (mem_write && !mem_lock) $fatal(1, \"unlocked atomic write\");\n\
                 if (mem_read && mem_write) $fatal(1, \"overlapping atomic phases\");\n\
                 if (mem_write) begin\n\
                     write_cycles <= write_cycles + 1;\n\
                     if (mem_strobe[0]) memory[7:0] <= mem_wdata[7:0];\n\
                     if (mem_strobe[1]) memory[15:8] <= mem_wdata[15:8];\n\
                     if (mem_strobe[2]) memory[23:16] <= mem_wdata[23:16];\n\
                     if (mem_strobe[3]) memory[31:24] <= mem_wdata[31:24];\n\
                     if (mem_strobe[4]) memory[39:32] <= mem_wdata[39:32];\n\
                     if (mem_strobe[5]) memory[47:40] <= mem_wdata[47:40];\n\
                     if (mem_strobe[6]) memory[55:48] <= mem_wdata[55:48];\n\
                     if (mem_strobe[7]) memory[63:56] <= mem_wdata[63:56];\n\
                 end\n\
             end\n\
             initial begin\n\
                 clk = 1'b0;\n\
                 rst = 1'b1;\n\
                 start = 1'b0;\n\
                 host_ready = 1'b0;\n\
                 host_answer = 64'd0;\n\
                 memory = 64'h{initial:016x};\n\
                 lock_cycles = 0;\n\
                 read_cycles = 0;\n\
                 write_cycles = 0;\n\
                 active_cycles = 0;\n\
                 repeat (2) @(posedge clk);\n\
                 @(negedge clk);\n\
                 rst = 1'b0;\n\
                 start = 1'b1;\n\
                 spun = 0;\n\
                 while (done !== 1'b1 && spun < 64) begin\n\
                     @(posedge clk);\n\
                     spun = spun + 1;\n\
                 end\n\
                 @(negedge clk);\n\
                 if (done !== 1'b1) $fatal(1, \"atomic timed out\");\n\
                 if (trapped !== 1'b0) $fatal(1, \"atomic trapped\");\n\
                 if (status !== 64'h{status:016x}) $fatal(1, \"old value missing\");\n\
                 if (memory !== 64'h{final_word:016x}) $fatal(1, \"memory differs\");\n\
                 if (lock_cycles !== {lock_cycles}) $fatal(1, \"lock duration differs\");\n\
                 if (read_cycles !== {reads}) $fatal(1, \"read count differs\");\n\
                 if (write_cycles !== {writes}) $fatal(1, \"write count differs\");\n\
                 if (active_cycles !== {total_cycles}) $fatal(1, \"retired cycle count differs\");\n\
                 if (mem_lock !== 1'b0) $fatal(1, \"lock stayed held\");\n\
                 if (dut.ATOMIC_CYCLES !== {cycles}) $fatal(1, \"wrong cycle profile\");\n\
                 $finish;\n\
             end\n\
         endmodule\n",
        cycles = board.cycles(InstructionClass::Atomic),
        total_cycles = scalar_cycles + atomic_cycles,
    )
}

fn run_circuit(board: &FpgaBoard, design_text: &str) {
    let design = path("representative", board, "v");
    let testbench = path("bench", board, "v");
    let executable = path("simulation", board, "vvp");
    std::fs::write(&design, design_text).expect("the design reaches a file");
    let old = u64::from(u32::from_be_bytes([0xde, 0xad, 0xbe, 0xef]));
    let operand = u64::from(u32::from_be_bytes([1, 2, 3, 4]));
    let answer = old.wrapping_add(operand) & u64::from(u32::MAX);
    let initial = physical_word(old, 4, ByteOrder::Big);
    let final_word = physical_word(answer, 4, ByteOrder::Big);
    std::fs::write(
        &testbench,
        bench(Bench {
            board,
            initial,
            status: old,
            final_word,
            reads: 1,
            writes: 1,
            scalar_cycles: 4,
        }),
    )
    .expect("the testbench reaches a file");
    let compiled = std::process::Command::new("iverilog")
        .arg("-g2012")
        .arg("-o")
        .arg(&executable)
        .arg(&testbench)
        .arg(&design)
        .output()
        .expect("Icarus Verilog is installed for the Verilog tests");
    assert!(
        compiled.status.success(),
        "Icarus refused {}:\n{}",
        board.target(),
        String::from_utf8_lossy(&compiled.stderr),
    );
    let ran = std::process::Command::new("vvp")
        .arg(&executable)
        .output()
        .expect("vvp is installed for the Verilog tests");
    std::fs::remove_file(&design).expect("the temporary design is removed");
    std::fs::remove_file(&testbench)
        .expect("the temporary testbench is removed");
    std::fs::remove_file(&executable)
        .expect("the temporary simulation is removed");
    assert!(
        ran.status.success(),
        "the atomic circuit failed for {}:\n{}\n{}",
        board.target(),
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr),
    );
}

fn run_atomic_circuit(
    board: &FpgaBoard,
    named: &str,
    design_text: &str,
    bench_text: &str,
) {
    let design = path(named, board, "v");
    let testbench = path(&format!("{named}-bench"), board, "v");
    let executable = path(&format!("{named}-simulation"), board, "vvp");
    std::fs::write(&design, design_text).expect("the design reaches a file");
    std::fs::write(&testbench, bench_text)
        .expect("the testbench reaches a file");
    let compiled = std::process::Command::new("iverilog")
        .arg("-g2012")
        .arg("-o")
        .arg(&executable)
        .arg(&testbench)
        .arg(&design)
        .output()
        .expect("Icarus Verilog is installed for the Verilog tests");
    assert!(
        compiled.status.success(),
        "Icarus refused {named}:\n{}",
        String::from_utf8_lossy(&compiled.stderr),
    );
    let ran = std::process::Command::new("vvp")
        .arg(&executable)
        .output()
        .expect("vvp is installed for the Verilog tests");
    std::fs::remove_file(&design).expect("the temporary design is removed");
    std::fs::remove_file(&testbench)
        .expect("the temporary testbench is removed");
    std::fs::remove_file(&executable)
        .expect("the temporary simulation is removed");
    assert!(
        ran.status.success(),
        "the atomic circuit failed for {named} on {}:\n{}\n{}",
        board.target(),
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr),
    );
}

#[test]
fn every_emitted_atomic_operation_runs_in_a_verilog_simulator() {
    let mut simulated = 0_usize;
    for board in FPGA_BOARDS {
        for tag in FIRST_ATOMIC_OPCODE.tag()..=LAST_ATOMIC_OPCODE.tag() {
            let opcode =
                Opcode::from_tag(tag).expect("the atomic run is closed");
            let Some(shape) = access(opcode) else {
                assert_eq!(opcode, Opcode::AtomicFence);
                let text = single_atomic_design(board, opcode, OLD, OPERAND);
                let initial = physical_word(OLD, 8, ByteOrder::Little);
                let testbench = bench(Bench {
                    board,
                    initial,
                    status: OLD,
                    final_word: initial,
                    reads: 0,
                    writes: 0,
                    scalar_cycles: 5,
                });
                run_atomic_circuit(
                    board,
                    &format!("{}-fence", opcode.tag()),
                    &text,
                    &testbench,
                );
                simulated += 1;
                continue;
            };
            let operation = shape.atomic.expect("the run names atomics only");
            let width = usize::from(shape.width.bytes());
            let bits = shape.width.bits();
            let order = shape.order.unwrap_or(ByteOrder::Little);
            let old = OLD & mask(bits);
            let operand = OPERAND & mask(bits);
            let cases = if matches!(operation, AtomicOperation::CompareAndSwap)
            {
                [Some(old), Some(old ^ 1)]
            } else {
                [Some(old), None]
            };
            for (case, expected) in cases.into_iter().flatten().enumerate() {
                let destination = match operation {
                    AtomicOperation::Store => expected,
                    AtomicOperation::Load
                    | AtomicOperation::CompareAndSwap
                    | AtomicOperation::Add
                    | AtomicOperation::Sub
                    | AtomicOperation::And
                    | AtomicOperation::Nand
                    | AtomicOperation::Or
                    | AtomicOperation::Xor
                    | AtomicOperation::Exchange
                    | AtomicOperation::SignedMin
                    | AtomicOperation::SignedMax
                    | AtomicOperation::UnsignedMin
                    | AtomicOperation::UnsignedMax => old,
                };
                let final_value =
                    written(operation, old, expected, operand, bits);
                let untouched = 0xa5a5_a5a5_a5a5_a5a5 & !mask(bits);
                let initial = physical_word(old, width, order) | untouched;
                let final_word =
                    physical_word(final_value, width, order) | untouched;
                let text =
                    single_atomic_design(board, opcode, expected, operand);
                let testbench = bench(Bench {
                    board,
                    initial,
                    status: destination,
                    final_word,
                    reads: u32::from(operation != AtomicOperation::Store),
                    writes: u32::from(operation != AtomicOperation::Load),
                    scalar_cycles: 5,
                });
                run_atomic_circuit(
                    board,
                    &format!("{}-{case}", opcode.tag()),
                    &text,
                    &testbench,
                );
                simulated += 1;
            }
        }
    }
    assert_eq!(
        simulated,
        106 * FPGA_BOARDS.len(),
        "each board runs ninety-eight accesses, seven failed comparisons and one fence"
    );
}

fn synthesise(board: &FpgaBoard, design_text: &str) {
    let design = path("synthesis", board, "v");
    std::fs::write(&design, design_text).expect("the design reaches a file");
    let script = format!(
        "read_verilog -sv -noautowire {}; hierarchy -top polytime_r0; \
         synth -top polytime_r0; check",
        design.display(),
    );
    let answer = std::process::Command::new("yosys")
        .arg("-q")
        .arg("-p")
        .arg(script)
        .output()
        .expect("Yosys is installed for the Verilog tests");
    std::fs::remove_file(&design).expect("the temporary design is removed");
    assert!(
        answer.status.success(),
        "Yosys refused {}:\n{}",
        board.target(),
        String::from_utf8_lossy(&answer.stderr),
    );
}

fn lint(board: &FpgaBoard, design_text: &str) {
    let design = path("lint", board, "v");
    std::fs::write(&design, design_text).expect("the design reaches a file");
    let answer = std::process::Command::new("verilator")
        .arg("--lint-only")
        .arg(&design)
        .output()
        .expect("Verilator is installed for the Verilog tests");
    std::fs::remove_file(&design).expect("the temporary design is removed");
    assert!(
        answer.status.success(),
        "Verilator refused {}:\n{}",
        board.target(),
        String::from_utf8_lossy(&answer.stderr),
    );
}

#[test]
fn every_fpga_target_runs_and_synthesises_its_atomic_implementation() {
    for board in FPGA_BOARDS {
        let text = representative_design(board);
        assert!(
            text.contains(&format!(
                "parameter integer CLOCK_HZ = {}",
                board.clock_hz()
            )),
            "{} lost its clock",
            board.target(),
        );
        assert!(
            text.contains(&format!(
                "parameter integer ATOMIC_CYCLES = {}",
                board.cycles(InstructionClass::Atomic)
            )),
            "{} lost its atomic schedule",
            board.target(),
        );
        match board.atomic() {
            AtomicImplementation::Serialized => {
                assert!(!text.contains("ram_style"));
                assert!(!text.contains("ramstyle"));
            }
            AtomicImplementation::InferredDualPort => {
                assert!(text.contains("(* ram_style = \"block\" *)"));
            }
            AtomicImplementation::InferredM20k => {
                assert!(text.contains("(* ramstyle = \"M20K\" *)"));
            }
        }
        lint(board, &text);
        run_circuit(board, &text);
        synthesise(board, &text);
    }
}

#[test]
fn capabilities_name_the_selected_board_clock_and_atomic_ordering() {
    let periods = [10_000_u32, 4_000, 3_334];
    for (board, period) in FPGA_BOARDS.iter().zip(periods) {
        let mut linear = vec![0_u8; LINEAR_BYTES];
        let mut object = vec![0_u8; OBJECT_BYTES];
        let bodies = [::polytime_machine_verilog::machine::Body {
            offset: 0_u32,
            length: 0,
            code_size: 0,
        }];
        let machine = VerilogMachine::<REGISTERS>::new(
            ::polytime_machine_verilog::machine::Creating {
                code: &[],
                bodies: &bodies,
                linear: &mut linear,
                object: &mut object,
                options: options(board.target()),
            },
        )
        .expect("the registered target resolves");
        assert_eq!(machine.board(), board);
        let capabilities = machine.capabilities();
        assert_eq!(capabilities.ordering, Ordering::Sequential);
        assert!(capabilities.needs_atomics());
        assert_eq!(
            capabilities
                .design
                .expect("a Verilog target has design properties")
                .clock_period_ps,
            Some(period),
        );
        assert_eq!(
            capabilities
                .timing
                .expect("a Verilog target has timings")
                .atomic,
            u32::from(board.cycles(InstructionClass::Atomic)),
        );
    }
}

#[test]
fn a_generic_or_unknown_fpga_target_is_refused() {
    for target in ["generic-fpga", "unknown-fpga"] {
        let mut linear = vec![0_u8; LINEAR_BYTES];
        let mut object = vec![0_u8; OBJECT_BYTES];
        let bodies = [::polytime_machine_verilog::machine::Body {
            offset: 0_u32,
            length: 0,
            code_size: 0,
        }];
        let answer = VerilogMachine::<REGISTERS>::new(
            ::polytime_machine_verilog::machine::Creating {
                code: &[],
                bodies: &bodies,
                linear: &mut linear,
                object: &mut object,
                options: options(target),
            },
        );
        assert!(answer.is_err(), "{target} is not a board target");
    }
}
